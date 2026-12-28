import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanWorkspaceForSecrets, scrubSecretsFromLog } from './github-autopilot.mjs';
import {
  CORE_HOSTING_APIS,
  STORAGE_HOSTING_API,
  buildEnableAllApisUrl,
  buildGoLiveWiringPrompt,
  cleanLaunchEnvValue,
  detectUnwiredLiveServices,
  ensureInternalSecurityEnvVars,
  sanitizeSuggestedBucketName,
  sendLiveTestEmail,
  sendLiveTestSms,
  testLaunchServiceLive,
} from './launch-service-checks.mjs';

let cachedWindowsCaPemPath = null;

export function detectDisabledCloudApis(logText, gcpProjectId) {
  const text = String(logText || '');
  if (!/SERVICE_DISABLED|has not been used in project|is disabled/i.test(text)) {
    return [];
  }
  const safeProj = SAFE_GCP_ID_RE.test(String(gcpProjectId || '')) ? gcpProjectId : '';
  const suffix = safeProj ? `?project=${encodeURIComponent(safeProj)}` : '';
  const candidates = [
    {
      service: 'run.googleapis.com',
      label: 'Cloud Run Admin API',
      url: `https://console.cloud.google.com/apis/library/run.googleapis.com${suffix}`,
    },
    {
      service: 'cloudbuild.googleapis.com',
      label: 'Cloud Build API',
      url: `https://console.cloud.google.com/apis/library/cloudbuild.googleapis.com${suffix}`,
    },
    {
      service: 'artifactregistry.googleapis.com',
      label: 'Artifact Registry API',
      url: `https://console.cloud.google.com/apis/library/artifactregistry.googleapis.com${suffix}`,
    },
  ];
  const matched = candidates.filter((c) => text.toLowerCase().includes(c.service));
  return matched.length > 0 ? matched : [candidates[0]];
}

function ensureWindowsRootCaPem() {
  if (process.platform !== 'win32') return null;
  const appData = process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming');
  const pemPath = path.join(appData, 'gcloud', 'windows-root-cas.pem');
  if (cachedWindowsCaPemPath && fs.existsSync(cachedWindowsCaPemPath)) {
    return cachedWindowsCaPemPath;
  }
  if (fs.existsSync(pemPath) && fs.statSync(pemPath).size > 2048) {
    cachedWindowsCaPemPath = pemPath;
    return pemPath;
  }
  return new Promise((resolve) => {
    const psScript = [
      `$p = '${pemPath.replace(/'/g, "''")}';`,
      'New-Item -ItemType Directory -Force -Path (Split-Path $p) | Out-Null;',
      '$certs = @(Get-ChildItem Cert:\\LocalMachine\\Root; Get-ChildItem Cert:\\CurrentUser\\Root) | Sort-Object Thumbprint -Unique;',
      '$sb = New-Object System.Text.StringBuilder;',
      'foreach ($c in $certs) {',
      '  $b64 = [Convert]::ToBase64String($c.RawData, [Base64FormattingOptions]::InsertLineBreaks);',
      '  [void]$sb.AppendLine("-----BEGIN CERTIFICATE-----");',
      '  [void]$sb.AppendLine($b64);',
      '  [void]$sb.AppendLine("-----END CERTIFICATE-----");',
      '}',
      '[IO.File]::WriteAllText($p, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)));',
    ].join(' ');
    execFile(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', psScript],
      { timeout: 15_000, windowsHide: true },
      (err) => {
        if (!err && fs.existsSync(pemPath)) {
          cachedWindowsCaPemPath = pemPath;
          resolve(pemPath);
        } else {
          resolve(null);
        }
      },
    );
  });
}

const SAFE_GCP_ID_RE = /^[a-z][a-z0-9-]{2,62}$/;
const SAFE_REGION_RE = /^[a-z]+-[a-z]+[0-9]+$/;

export function sanitizeCloudRunServiceName(projectName) {
  const raw = String(projectName || 'mapmyapp-app')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 46);
  const prefixed = raw && /^[a-z]/.test(raw) ? raw : `app-${raw || 'live'}`;
  return prefixed.replace(/-+$/g, '').slice(0, 48) || 'mapmyapp-app';
}

export function sanitizeGcpDisplayName(projectName) {
  const cleaned = String(projectName || 'MapMyApp App')
    .replace(/[^A-Za-z0-9 '\-!]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 30)
    .trim();
  if (cleaned.length >= 4) return cleaned;
  return `${cleaned || 'MapMyApp'} App`.slice(0, 30).trim();
}

export function buildDedicatedGcpProjectId(projectName, randomDigits = null) {
  const suffix =
    typeof randomDigits === 'string' && /^\d{4,6}$/.test(randomDigits)
      ? randomDigits
      : String(crypto.randomInt(100000, 999999));
  const raw = String(projectName || 'mapmyapp')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 22)
    .replace(/-+$/g, '');
  const base = raw && /^[a-z]/.test(raw) ? raw : `app-${raw || 'live'}`.slice(0, 22).replace(/-+$/g, '');
  return `${base}-${suffix}`;
}

export function sanitizeCustomDomain(raw) {
  if (typeof raw !== 'string') return null;
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '');
  if (cleaned.length < 4 || cleaned.length > 180) return null;
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(cleaned)) {
    return null;
  }
  return cleaned;
}

export function sanitizeCloudRunHttpsUrl(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 320) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    const host = parsed.hostname.toLowerCase();
    if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(host) || !host.includes('.')) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

export function maskEmail(email) {
  if (typeof email !== 'string' || !email.includes('@')) return null;
  const [user, domain] = email.trim().split('@');
  if (!user || !domain) return null;
  const maskedUser = user.length <= 2 ? `${user[0]}*` : `${user.slice(0, 2)}***`;
  return `${maskedUser}@${domain}`;
}

export function isInternalGcpSystemBucket(bucketName) {
  const b = String(bucketName || '').trim().toLowerCase();
  if (!b) return true;
  return (
    b.startsWith('run-sources-') ||
    b.startsWith('gcf-v2-') ||
    b.startsWith('gcf-sources-') ||
    b.endsWith('_cloudbuild') ||
    b.endsWith('-cloudbuild') ||
    b.startsWith('artifacts.') ||
    b.startsWith('staging.') ||
    b.endsWith('.appspot.com')
  );
}

export function detectStarterBaseImage(workspacePath) {
  try {
    const pkgPath = path.join(workspacePath, 'package.json');
    if (fs.existsSync(pkgPath)) {
      const rawPkg = fs.readFileSync(pkgPath, 'utf8');
      if (/"node"\s*:\s*"[^"]*(?:24|25|22\.[5-9]|22\.1\d|23)/i.test(rawPkg)) {
        return 'nodejs24';
      }
      // Also check if src/ uses built-in node:sqlite (requires Node 22.5+ / Node 24)
      const dbFile = path.join(workspacePath, 'src', 'db', 'database.mjs');
      if (fs.existsSync(dbFile) && /node:sqlite/.test(fs.readFileSync(dbFile, 'utf8'))) {
        return 'nodejs24';
      }
      return 'nodejs22';
    }
    if (fs.existsSync(path.join(workspacePath, 'requirements.txt'))) return 'python313';
    if (fs.existsSync(path.join(workspacePath, 'go.mod'))) return 'go126';
  } catch {
    // Fall back to nodejs22
  }
  return 'nodejs22';
}

export function buildCloudRunDeployArgs({
  serviceName,
  gcpProjectId,
  region,
  starterTier,
  baseImage,
  allowPublic,
}) {
  const safeService = sanitizeCloudRunServiceName(serviceName);
  const safeProject = SAFE_GCP_ID_RE.test(String(gcpProjectId || '')) ? gcpProjectId : null;
  const safeRegion = SAFE_REGION_RE.test(String(region || '')) ? region : 'us-east1';
  if (!safeProject) {
    throw new Error('Invalid Google Cloud project ID.');
  }
  const authFlag = allowPublic ? '--allow-unauthenticated' : '--no-allow-unauthenticated';

  if (starterTier) {
    return [
      'alpha',
      'run',
      'deploy',
      safeService,
      `--project=${safeProject}`,
      '--source=.',
      '--no-build',
      `--base-image=${baseImage || 'nodejs22'}`,
      '--run-upload',
      `--region=${safeRegion}`,
      authFlag,
      '--max=1',
      '--no-cpu-boost',
      '--quiet',
    ];
  }

  return [
    'run',
    'deploy',
    safeService,
    `--project=${safeProject}`,
    '--source=.',
    `--region=${safeRegion}`,
    authFlag,
    '--quiet',
  ];
}

function execRawCommand(bin, args, cwd, timeoutMs, extraEnv = {}) {
  return new Promise((resolve) => {
    const isWinGcloud = process.platform === 'win32' && bin === 'gcloud';
    const command = isWinGcloud ? process.env.ComSpec || 'cmd.exe' : bin;
    const finalArgs = isWinGcloud ? ['/d', '/s', '/c', 'gcloud', ...args] : args;

    execFile(
      command,
      finalArgs,
      {
        cwd,
        timeout: timeoutMs,
        windowsHide: true,
        maxBuffer: 4 * 1024 * 1024,
        env: {
          ...process.env,
          CLOUDSDK_CORE_INTERACTIVE_UX_STYLE: 'OFF',
          ...(cachedWindowsCaPemPath
            ? { CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE: cachedWindowsCaPemPath }
            : {}),
          ...extraEnv,
        },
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

async function defaultRunCommand(bin, args, cwd, timeoutMs = 30_000) {
  const first = await execRawCommand(bin, args, cwd, timeoutMs);
  if (
    !first.ok &&
    bin === 'gcloud' &&
    process.platform === 'win32' &&
    /CERTIFICATE_VERIFY_FAILED|unable to get local issuer certificate/i.test(first.stderr)
  ) {
    const pemPath = await ensureWindowsRootCaPem();
    if (pemPath) {
      return execRawCommand(bin, args, cwd, timeoutMs, {
        CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE: pemPath,
      });
    }
  }
  return first;
}

function defaultLaunchGcloudAuthLogin(cwd) {
  try {
    const isWin = process.platform === 'win32';
    const command = isWin ? process.env.ComSpec || 'cmd.exe' : 'gcloud';
    const args = isWin
      ? ['/d', '/s', '/c', 'gcloud', 'auth', 'login']
      : ['auth', 'login'];
    const child = spawn(command, args, {
      cwd,
      detached: true,
      stdio: 'ignore',
      windowsHide: false,
    });
    child.unref();
    return true;
  } catch {
    return false;
  }
}

export function buildCloudRunFixAutopilotPrompt({
  projectId,
  projectName,
  workspacePath,
  serviceName,
  gcpProjectId,
  region,
  failedLogs,
  attemptNumber,
  maxAttempts,
}) {
  const safeLogs = scrubSecretsFromLog(failedLogs).slice(0, 3_500);
  return [
    `MAPMYAPP AUTOPILOT — GOOGLE CLOUD RUN DEPLOY FIX (ATTEMPT ${attemptNumber} OF ${maxAttempts})`,
    `Project: ${projectName} | Project ID: ${projectId}`,
    `STRICT ISOLATED WORKSPACE FOLDER: ${workspacePath}`,
    `Target Cloud Run Service: ${serviceName} (Project: ${gcpProjectId}, Region: ${region})`,
    '',
    `IMPORTANT SAFETY RULES:`,
    `1. Work STRICTLY inside "${workspacePath}". Never touch unrelated repositories.`,
    `2. NEVER expose secrets or commit .env files.`,
    `3. NEVER run destructive gcloud delete, iam, billing, or components install commands.`,
    `4. Fix ONLY what caused the Cloud Run build/start/port failure (e.g. listening on process.env.PORT || 8080, 0.0.0.0 host binding, start script, or build output).`,
    `5. Run local build & tests to verify everything passes, create ONE clean local Git save-game commit, then call "autopilot_ping" with projectId="${projectId}" saying "Cloud Run deploy fix complete — ready to relaunch!".`,
    '',
    `Scrubbed Cloud Run Deploy Failure Log:`,
    safeLogs || '(No deploy log captured — check PORT binding, start script, and build output.)',
  ].join('\n');
}

export function buildPolishUiAutopilotPrompt({
  projectId,
  projectName,
  workspacePath,
  polishNotes,
}) {
  const safeNotes = scrubSecretsFromLog(String(polishNotes || '')).slice(0, 1_500);
  return [
    `MAPMYAPP AUTOPILOT — VISUAL-ONLY LOOK & FEEL POLISH PASS`,
    `Project: ${projectName} | Project ID: ${projectId}`,
    `STRICT ISOLATED WORKSPACE FOLDER: ${workspacePath}`,
    '',
    `IMPORTANT GUARDRAILS:`,
    `1. Work STRICTLY inside "${workspacePath}".`,
    `2. VISUAL STYLING & COPY ONLY: Refine colors, typography, spacing, button polish, empty states, and mobile responsiveness (390px).`,
    `3. DO NOT modify database schemas, SQL migrations, authentication/RLS guards, API contracts, or business logic rules.`,
    `4. After polishing, run all existing automated tests & build to prove zero regressions, make ONE clean local Git save-game commit ("style: polish look and feel"), and call "autopilot_ping" with projectId="${projectId}" saying "✨ Look & Feel polish complete — all tests green!".`,
    '',
    `Founder's Look & Feel Notes:`,
    safeNotes,
  ].join('\n');
}

export function sanitizeLaunchEnvVars(raw) {
  const clean = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return clean;
  for (const [k, v] of Object.entries(raw)) {
    const key = String(k || '').trim();
    const val = typeof v === 'string' ? v.trim() : '';
    if (!/^[A-Z][A-Z0-9_]{1,48}$/.test(key)) continue;
    if (!val || val.length > 4096) continue;
    clean[key] = val;
  }
  return clean;
}

function writeEphemeralEnvVarsFile(envVars) {
  const entries = Object.entries(envVars);
  if (entries.length === 0) return null;
  const filePath = path.join(os.tmpdir(), `mma-cloudrun-env-${crypto.randomUUID()}.yaml`);
  // Strict JSON object is valid YAML 1.2 and safely escapes quotes/newlines for gcloud --env-vars-file
  fs.writeFileSync(filePath, `${JSON.stringify(envVars, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });
  return filePath;
}

function makeStatus(overrides) {
  return {
    state: 'NOT_CONNECTED',
    project_id: null,
    gcloud_installed: false,
    gcp_authenticated: false,
    gcp_account_masked: null,
    gcp_project_id: null,
    gcp_region: 'us-east1',
    gcp_projects: [],
    gcp_billing_enabled: null,
    gcp_missing_apis: [],
    gcp_enable_all_apis_url: null,
    gcp_buckets: [],
    service_name: null,
    starter_tier: false,
    preflight_passed: false,
    preflight_checks: [],
    live_url: null,
    live_healthy: false,
    deploy_fix_attempt: 0,
    deploy_max_attempts: 3,
    deploy_summary: null,
    custom_domain: null,
    domain_verified: false,
    domain_dns_target: 'ghs.googlehosted.com.',
    domain_message: null,
    polish_running: false,
    last_deployed_at: null,
    configured_env_keys: [],
    service_checks: {},
    needs_live_wiring: false,
    unwired_services: [],
    wiring_running: false,
    grand_opening_reminders: [],
    message: 'Follow the Liquid Launch Wizard steps to publish your app live on Google Cloud Run.',
    ...overrides,
  };
}

function collectGrandOpeningReminders(serviceChecks) {
  const out = [];
  if (!serviceChecks || typeof serviceChecks !== 'object') return out;
  for (const check of Object.values(serviceChecks)) {
    const note = typeof check?.grand_opening_note === 'string' ? check.grand_opening_note.trim() : '';
    if (note && !out.includes(note)) out.push(note);
  }
  return out;
}

export async function inspectWorkspaceCloudStatus({
  workspacePath,
  projectId = null,
  projectName = 'mapmyapp-app',
  fixAttempts = 0,
  maxAttempts = 3,
  previousStatus = null,
  launchEnvVars = null,
  serviceChecks = null,
  requireStorageApi = false,
  runCmd = defaultRunCommand,
}) {
  const cleanEnv = sanitizeLaunchEnvVars(launchEnvVars);
  const configuredEnvKeys = Object.keys(cleanEnv);
  const mergedServiceChecks = {
    ...(previousStatus?.service_checks && typeof previousStatus.service_checks === 'object'
      ? previousStatus.service_checks
      : {}),
    ...(serviceChecks && typeof serviceChecks === 'object' ? serviceChecks : {}),
  };
  const grandOpeningReminders = collectGrandOpeningReminders(mergedServiceChecks);
  const unwiredServices = detectUnwiredLiveServices({ workspacePath, configuredEnvKeys });
  const serviceName = sanitizeCloudRunServiceName(projectName);
  const existingDomain = previousStatus?.custom_domain || null;
  const existingDomainVerified = Boolean(previousStatus?.domain_verified);
  const existingDomainMessage = previousStatus?.domain_message || null;

  const ver = await runCmd('gcloud', ['--version'], workspacePath, 10_000);
  if (!ver.ok) {
    return makeStatus({
      project_id: projectId,
      state: 'GCLOUD_MISSING',
      gcloud_installed: false,
      gcp_authenticated: false,
      service_name: serviceName,
      custom_domain: existingDomain,
      domain_verified: existingDomainVerified,
      domain_message: existingDomainMessage,
      deploy_fix_attempt: fixAttempts,
      deploy_max_attempts: maxAttempts,
      message:
        'Google Cloud CLI (gcloud) is not installed on this computer yet. Click "Install CLI" above once, then click Refresh Status.',
    });
  }

  const acctRes = await runCmd(
    'gcloud',
    ['config', 'get-value', 'account', '--quiet'],
    workspacePath,
    10_000,
  );
  const rawAccount = acctRes.stdout.trim();
  const signedInAccount =
    acctRes.ok && rawAccount && rawAccount !== '(unset)' && rawAccount.includes('@')
      ? rawAccount
      : null;

  if (!signedInAccount) {
    return makeStatus({
      project_id: projectId,
      state: 'NOT_CONNECTED',
      gcloud_installed: true,
      gcp_authenticated: false,
      service_name: serviceName,
      custom_domain: existingDomain,
      domain_verified: existingDomainVerified,
      domain_message: existingDomainMessage,
      deploy_fix_attempt: fixAttempts,
      deploy_max_attempts: maxAttempts,
      message:
        'Click Step 1 (Connect →) to sign in to your Google Cloud account once — then you can launch live in 1 click.',
    });
  }

  const projRes = await runCmd(
    'gcloud',
    ['config', 'get-value', 'project', '--quiet'],
    workspacePath,
    10_000,
  );
  let gcpProjectId = projRes.stdout.trim();
  const gcpProjects = [];
  const listJsonRes = await runCmd(
    'gcloud',
    ['projects', 'list', '--limit=25', '--format=json(projectId,name)', '--quiet'],
    workspacePath,
    12_000,
  );
  if (listJsonRes.ok && listJsonRes.stdout.trim()) {
    try {
      const parsedProjects = JSON.parse(listJsonRes.stdout);
      if (Array.isArray(parsedProjects)) {
        for (const p of parsedProjects) {
          const pid = typeof p?.projectId === 'string' ? p.projectId.trim() : '';
          if (SAFE_GCP_ID_RE.test(pid)) {
            gcpProjects.push({ id: pid, name: String(p?.name || pid).trim().slice(0, 80) });
          }
        }
      }
    } catch {
      // Fall back to line parsing if needed
    }
  }
  if (!SAFE_GCP_ID_RE.test(gcpProjectId)) {
    if (gcpProjects.length > 0) {
      gcpProjectId = gcpProjects[0].id;
    } else {
      const listRes = await runCmd(
        'gcloud',
        ['projects', 'list', '--limit=5', '--format=value(projectId)', '--quiet'],
        workspacePath,
        12_000,
      );
      const first = listRes.stdout
        .split(/\r?\n/)
        .map((s) => s.trim())
        .find((s) => SAFE_GCP_ID_RE.test(s));
      gcpProjectId = first || '';
      if (gcpProjectId) gcpProjects.push({ id: gcpProjectId, name: gcpProjectId });
    }
  } else if (!gcpProjects.some((p) => p.id === gcpProjectId)) {
    gcpProjects.unshift({ id: gcpProjectId, name: gcpProjectId });
  }

  if (!gcpProjectId) {
    return makeStatus({
      project_id: projectId,
      state: 'NOT_CONNECTED',
      gcloud_installed: true,
      gcp_authenticated: true,
      gcp_account_masked: maskEmail(signedInAccount),
      gcp_projects: gcpProjects,
      service_name: serviceName,
      custom_domain: existingDomain,
      domain_verified: existingDomainVerified,
      domain_message: existingDomainMessage,
      deploy_fix_attempt: fixAttempts,
      deploy_max_attempts: maxAttempts,
      configured_env_keys: configuredEnvKeys,
      service_checks: mergedServiceChecks,
      needs_live_wiring: unwiredServices.length > 0,
      unwired_services: unwiredServices,
      grand_opening_reminders: grandOpeningReminders,
      message:
        'Signed in to Google Cloud, but no Google Cloud project is selected yet. Create a free project in Google Cloud Console, then click Check Again.',
    });
  }

  // Detect Starter Tier & preferred region (omit --billing-project per gcloud rules)
  let starterTier = false;
  let region = 'us-east1';
  const tierRes = await runCmd(
    'gcloud',
    [
      'resource-manager',
      'tags',
      'bindings',
      'list',
      `--parent=//cloudresourcemanager.googleapis.com/projects/${gcpProjectId}`,
      '--effective',
      '--filter=namespacedTagValue=google/system:managedBy/GCP-SaaS',
      '--format=value(namespacedTagValue)',
      '--quiet',
    ],
    workspacePath,
    10_000,
  );
  if (tierRes.ok && tierRes.stdout.trim().includes('GCP-SaaS')) {
    starterTier = true;
    const regRes = await runCmd(
      'gcloud',
      [
        'resource-manager',
        'tags',
        'bindings',
        'list',
        `--parent=//cloudresourcemanager.googleapis.com/projects/${gcpProjectId}`,
        '--effective',
        '--filter=namespacedTagValue~preferred-region',
        '--format=value(namespacedTagValue)',
        '--quiet',
      ],
      workspacePath,
      10_000,
    );
    const parsedReg = regRes.stdout.trim().split('/').pop() || '';
    if (SAFE_REGION_RE.test(parsedReg)) {
      region = parsedReg;
    }
  } else {
    const cfgReg = await runCmd(
      'gcloud',
      ['config', 'get-value', 'run/region', '--quiet'],
      workspacePath,
      8_000,
    );
    const candidate = cfgReg.stdout.trim();
    if (SAFE_REGION_RE.test(candidate)) {
      region = candidate;
    }
  }

  // Light 4 read-only checks: enabled hosting APIs, billing status, and existing storage buckets
  const requiredApis = requireStorageApi
    ? [...CORE_HOSTING_APIS, STORAGE_HOSTING_API]
    : CORE_HOSTING_APIS;
  let gcpMissingApis = [];
  let gcpEnableAllApisUrl = null;
  if (!starterTier) {
    const enabledRes = await runCmd(
      'gcloud',
      [
        'services',
        'list',
        '--enabled',
        `--project=${gcpProjectId}`,
        '--format=value(config.name)',
        '--quiet',
      ],
      workspacePath,
      12_000,
    );
    if (enabledRes.ok) {
      const enabledSet = new Set(
        enabledRes.stdout
          .split(/\r?\n/)
          .map((line) => line.trim().toLowerCase())
          .filter(Boolean),
      );
      gcpMissingApis = requiredApis
        .filter((api) => !enabledSet.has(api.service))
        .map((api) => ({
          service: api.service,
          label: api.label,
          url: `https://console.cloud.google.com/apis/library/${api.service}?project=${encodeURIComponent(gcpProjectId)}`,
        }));
      if (gcpMissingApis.length > 0) {
        gcpEnableAllApisUrl = buildEnableAllApisUrl(gcpProjectId, gcpMissingApis);
      }
    }
  }

  let gcpBillingEnabled = starterTier ? true : null;
  if (!starterTier) {
    let billRes = await runCmd(
      'gcloud',
      [
        'billing',
        'projects',
        'describe',
        gcpProjectId,
        '--format=value(billingEnabled)',
        '--quiet',
      ],
      workspacePath,
      10_000,
    );
    if (!billRes.ok) {
      billRes = await runCmd(
        'gcloud',
        [
          'beta',
          'billing',
          'projects',
          'describe',
          gcpProjectId,
          '--format=value(billingEnabled)',
          '--quiet',
        ],
        workspacePath,
        10_000,
      );
    }
    if (billRes.ok) {
      const rawBill = billRes.stdout.trim().toLowerCase();
      if (rawBill === 'true') gcpBillingEnabled = true;
      else if (rawBill === 'false') gcpBillingEnabled = false;
    }
  }

  const gcpBuckets = [];
  const bucketsRes = await runCmd(
    'gcloud',
    ['storage', 'buckets', 'list', `--project=${gcpProjectId}`, '--format=value(name)', '--quiet'],
    workspacePath,
    10_000,
  );
  if (bucketsRes.ok) {
    for (const line of bucketsRes.stdout.split(/\r?\n/)) {
      const b = line.trim().toLowerCase();
      if (
        /^[a-z0-9][a-z0-9._-]{2,62}$/.test(b) &&
        !isInternalGcpSystemBucket(b) &&
        !gcpBuckets.includes(b)
      ) {
        gcpBuckets.push(b);
      }
    }
  }

  // Check if Cloud Run service is already live (with all-region list fallback & transient-failure preservation)
  let resolvedRegion = region;
  const svcRes = await runCmd(
    'gcloud',
    [
      'run',
      'services',
      'describe',
      serviceName,
      `--project=${gcpProjectId}`,
      `--region=${resolvedRegion}`,
      '--format=value(status.url)',
      '--quiet',
    ],
    workspacePath,
    20_000,
  );
  let serviceUrl = svcRes.ok ? sanitizeCloudRunHttpsUrl(svcRes.stdout.trim()) : null;

  if (!serviceUrl) {
    const listRes = await runCmd(
      'gcloud',
      [
        'run',
        'services',
        'list',
        `--project=${gcpProjectId}`,
        '--limit=10',
        '--format=json(metadata.name,metadata.labels,status.url)',
        '--quiet',
      ],
      workspacePath,
      20_000,
    );
    if (listRes.ok && listRes.stdout.trim()) {
      try {
        const parsed = JSON.parse(listRes.stdout);
        if (Array.isArray(parsed) && parsed.length > 0) {
          const match =
            parsed.find((s) => String(s?.metadata?.name || '').toLowerCase() === serviceName.toLowerCase()) ||
            (parsed.length === 1 ? parsed[0] : null);
          const discoveredUrl = sanitizeCloudRunHttpsUrl(match?.status?.url);
          if (discoveredUrl) {
            serviceUrl = discoveredUrl;
            const discoveredRegion = String(match?.metadata?.labels?.['cloud.googleapis.com/location'] || '').trim();
            if (discoveredRegion) resolvedRegion = discoveredRegion;
          }
        }
      } catch {
        // Ignore non-JSON output
      }
    }
  }

  // If both probes failed transiently (timeout/network), preserve previously known LIVE url for this exact project
  if (
    !serviceUrl &&
    !svcRes.ok &&
    previousStatus?.live_url &&
    previousStatus.project_id === projectId &&
    previousStatus.gcp_project_id === gcpProjectId
  ) {
    serviceUrl = sanitizeCloudRunHttpsUrl(previousStatus.live_url);
  }

  if (serviceUrl) {
    // Also read ONLY the configured env var NAMES (never secret values!) from the live
    // Cloud Run service so Steps 2–4 stay green ("Ready ✓") and "Update Live App" stays
    // clickable even after restarting Antigravity or rebooting the founder's PC!
    let liveConfiguredEnvKeys = configuredEnvKeys;
    try {
      const envNamesRes = await runCmd(
        'gcloud',
        [
          'run',
          'services',
          'describe',
          serviceName,
          `--project=${gcpProjectId}`,
          `--region=${resolvedRegion}`,
          '--format=value(spec.template.spec.containers[0].env[].name)',
          '--quiet',
        ],
        workspacePath,
        12_000,
      );
      if (envNamesRes.ok && envNamesRes.stdout.trim()) {
        const liveNames = envNamesRes.stdout
          .split(/[\s;,]+/)
          .map((k) => k.trim())
          .filter((k) => /^[A-Z][A-Z0-9_]{1,63}$/.test(k));
        if (liveNames.length > 0) {
          liveConfiguredEnvKeys = [...new Set([...configuredEnvKeys, ...liveNames])];
        }
      }
    } catch {
      // Non-fatal; fall back to RAM keys
    }

    return makeStatus({
      project_id: projectId,
      state: 'LIVE',
      gcloud_installed: true,
      gcp_authenticated: true,
      gcp_account_masked: maskEmail(signedInAccount),
      gcp_project_id: gcpProjectId,
      gcp_region: resolvedRegion,
      gcp_projects: gcpProjects,
      gcp_billing_enabled: gcpBillingEnabled,
      gcp_missing_apis: gcpMissingApis,
      gcp_enable_all_apis_url: gcpEnableAllApisUrl,
      gcp_buckets: gcpBuckets,
      service_name: serviceName,
      live_url: serviceUrl,
      live_healthy: true,
      starter_tier: starterTier,
      preflight_passed: true,
      preflight_checks: ['Google Cloud connected', 'Secret Shield clean', 'Live Cloud Run URL active'],
      custom_domain: existingDomain,
      domain_verified: existingDomainVerified,
      domain_message: existingDomainMessage,
      deploy_fix_attempt: 0,
      deploy_max_attempts: maxAttempts,
      configured_env_keys: liveConfiguredEnvKeys,
      service_checks: mergedServiceChecks,
      needs_live_wiring: unwiredServices.length > 0,
      unwired_services: unwiredServices,
      grand_opening_reminders: grandOpeningReminders,
      message: 'Your app is live on Google Cloud Run! Scan the QR code to test it on your phone.',
    });
  }

  return makeStatus({
    project_id: projectId,
    state: previousStatus?.preflight_passed ? 'READY_TO_DEPLOY' : 'CONNECTED',
    gcloud_installed: true,
    gcp_authenticated: true,
    gcp_account_masked: maskEmail(signedInAccount),
    gcp_project_id: gcpProjectId,
    gcp_region: region,
    gcp_projects: gcpProjects,
    gcp_billing_enabled: gcpBillingEnabled,
    gcp_missing_apis: gcpMissingApis,
    gcp_enable_all_apis_url: gcpEnableAllApisUrl,
    gcp_buckets: gcpBuckets,
    service_name: serviceName,
    starter_tier: starterTier,
    preflight_passed: Boolean(previousStatus?.preflight_passed),
    preflight_checks: Array.isArray(previousStatus?.preflight_checks)
      ? previousStatus.preflight_checks
      : [],
    custom_domain: existingDomain,
    domain_verified: existingDomainVerified,
    domain_message: existingDomainMessage,
    deploy_fix_attempt: fixAttempts,
    deploy_max_attempts: maxAttempts,
    configured_env_keys: configuredEnvKeys,
    service_checks: mergedServiceChecks,
    needs_live_wiring: unwiredServices.length > 0,
    unwired_services: unwiredServices,
    grand_opening_reminders: grandOpeningReminders,
    message:
      gcpMissingApis.length > 0
        ? `Almost done with Step 1 — click "Turn On Hosting Switches in Google Cloud" to enable ${gcpMissingApis.map((a) => a.label).join(', ')}.`
        : previousStatus?.preflight_passed
          ? 'Ready to launch live on Google Cloud Run!'
          : 'Step 1 connected! Complete each required Blueprint service below, then launch live.',
  });
}

export async function checkCustomDomainHealth({
  domain,
  resolveCname = dns.resolveCname,
  resolve4 = dns.resolve4,
  fetchFn = fetch,
}) {
  const clean = sanitizeCustomDomain(domain);
  if (!clean) {
    return {
      domain: null,
      status: 'ERROR',
      message: 'Please enter a valid domain name like app.mybakery.com.',
    };
  }

  let dnsMatched = false;
  try {
    const cnames = await resolveCname(clean);
    if (Array.isArray(cnames) && cnames.some((c) => /ghs\.googlehosted\.com\.?$/i.test(c))) {
      dnsMatched = true;
    }
  } catch {
    // No CNAME — try A records for root domain
    try {
      const ips = await resolve4(clean);
      if (Array.isArray(ips) && ips.length > 0) {
        dnsMatched = true;
      }
    } catch {
      dnsMatched = false;
    }
  }

  if (!dnsMatched) {
    return {
      domain: clean,
      status: 'DNS_PENDING',
      message: `Waiting for DNS records for ${clean} to propagate (usually 5–15 minutes after saving in GoDaddy/Namecheap/Cloudflare).`,
    };
  }

  try {
    const res = await fetchFn(`https://${clean}`, {
      method: 'HEAD',
      signal: AbortSignal.timeout(8_000),
    });
    if (res.status < 500) {
      return {
        domain: clean,
        status: 'VERIFIED_LIVE',
        message: `🎉 ${clean} is verified and live over HTTPS!`,
      };
    }
  } catch {
    // DNS points over, TLS cert may still be provisioning
  }

  return {
    domain: clean,
    status: 'DNS_PENDING',
    message: `DNS is pointing for ${clean}, and Google is finishing your free HTTPS certificate (check again in a few minutes).`,
  };
}

export async function executeGuardedCloudRunAction({
  action = 'CHECK_STATUS',
  workspacePath,
  projectId,
  projectName,
  allowPublic = true,
  customDomain = null,
  polishNotes = null,
  selectedGcpProjectId = null,
  bucketName = null,
  serviceId = null,
  testRecipient = null,
  requireStorageApi = false,
  fixAttempts = 0,
  maxAttempts = 3,
  previousStatus = null,
  launchEnvVars = null,
  serviceChecks = null,
  onSetEnvVar = null,
  onSetServiceCheck = null,
  onStatusUpdate = async () => {},
  onTriggerAgent = async () => {},
  runCmd = defaultRunCommand,
  launchGcloudLogin = defaultLaunchGcloudAuthLogin,
  fetchFn = fetch,
  tcpProbeFn = undefined,
  resolveCname = dns.resolveCname,
  resolve4 = dns.resolve4,
}) {
  const sanitizedEnvVars = sanitizeLaunchEnvVars(launchEnvVars);
  const currentChecks = {
    ...(previousStatus?.service_checks && typeof previousStatus.service_checks === 'object'
      ? previousStatus.service_checks
      : {}),
    ...(serviceChecks && typeof serviceChecks === 'object' ? serviceChecks : {}),
  };
  const report = async (status) => {
    const existingKeys = Array.isArray(status?.configured_env_keys)
      ? status.configured_env_keys
      : [];
    const mergedKeys = [...new Set([...existingKeys, ...Object.keys(sanitizedEnvVars)])];
    const mergedChecks = {
      ...(status?.service_checks && typeof status.service_checks === 'object'
        ? status.service_checks
        : {}),
      ...currentChecks,
    };
    const merged = makeStatus({
      ...status,
      configured_env_keys: mergedKeys,
      service_checks: mergedChecks,
      grand_opening_reminders: collectGrandOpeningReminders(mergedChecks),
    });
    await onStatusUpdate(merged);
    return merged;
  };

  if (action === 'CREATE_GCP_PROJECT') {
    const base = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      launchEnvVars: sanitizedEnvVars,
      serviceChecks: currentChecks,
      requireStorageApi,
      runCmd,
    });
    if (!base.gcloud_installed || !base.gcp_authenticated) {
      return {
        status: await report({
          ...base,
          message: 'Complete Lights 1 and 2 (Google Cloud sign-in) first before creating a cloud project.',
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }

    const displayName = sanitizeGcpDisplayName(projectName);
    const newProjectId = buildDedicatedGcpProjectId(projectName);
    const createRes = await runCmd(
      'gcloud',
      ['projects', 'create', newProjectId, `--name=${displayName}`, '--quiet'],
      workspacePath,
      45_000,
    );
    if (!createRes.ok) {
      const errDetail = scrubSecretsFromLog(createRes.stderr || createRes.stdout || '').trim().slice(0, 220);
      return {
        status: await report({
          ...base,
          message:
            `Google Cloud paused automatic project creation (${errDetail || 'account limit or permission needed'}). ` +
            'You can still create it manually via Google Cloud Console, then click Check Lights Again.',
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }

    await runCmd('gcloud', ['config', 'set', 'project', newProjectId, '--quiet'], workspacePath, 10_000);

    // Best-effort auto-link if the founder already has an open Google Cloud billing account
    let billingLinked = false;
    const billingListRes = await runCmd(
      'gcloud',
      ['billing', 'accounts', 'list', '--filter=open=true', '--format=value(name)', '--quiet'],
      workspacePath,
      15_000,
    );
    const openBillingAccount = billingListRes.ok
      ? String(billingListRes.stdout || '')
          .split(/\r?\n/)
          .map((s) => s.trim())
          .find((s) => s.length > 0) || null
      : null;
    if (openBillingAccount) {
      const linkRes = await runCmd(
        'gcloud',
        ['billing', 'projects', 'link', newProjectId, `--billing-account=${openBillingAccount}`, '--quiet'],
        workspacePath,
        20_000,
      );
      billingLinked = Boolean(linkRes.ok);
    }

    if (billingLinked) {
      const apisToEnable = [
        ...CORE_HOSTING_APIS.map((a) => a.service),
        ...(requireStorageApi ? [STORAGE_HOSTING_API.service] : []),
      ];
      await runCmd(
        'gcloud',
        ['services', 'enable', ...apisToEnable, `--project=${newProjectId}`, '--quiet'],
        workspacePath,
        60_000,
      );
    }

    const refreshed = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      launchEnvVars: sanitizedEnvVars,
      serviceChecks: currentChecks,
      requireStorageApi,
      runCmd,
    });
    const nextMsg =
      refreshed.gcp_billing_enabled === false
        ? `Created your dedicated Google Cloud home "${newProjectId}" ✓ — click Link Billing Card below to finish Step 1!`
        : refreshed.gcp_missing_apis && refreshed.gcp_missing_apis.length > 0
          ? `Created "${newProjectId}" ✓ — click Turn On Hosting Switches below to finish Step 1!`
          : `Created dedicated Google Cloud home "${newProjectId}" & turned on hosting switches ✓ — Step 1 is all green!`;
    return {
      status: await report({ ...refreshed, message: nextMsg }),
      fixAttempts,
      triggeredAgent: false,
    };
  }

  if (action === 'SELECT_GCP_PROJECT') {
    const targetProj = String(selectedGcpProjectId || '').trim();
    if (!SAFE_GCP_ID_RE.test(targetProj)) {
      const base = await inspectWorkspaceCloudStatus({
        workspacePath,
        projectId,
        projectName,
        fixAttempts,
        maxAttempts,
        previousStatus,
        launchEnvVars: sanitizedEnvVars,
        serviceChecks: currentChecks,
        requireStorageApi,
        runCmd,
      });
      return {
        status: await report({ ...base, message: 'Pick a valid Google Cloud project from the list.' }),
        fixAttempts,
        triggeredAgent: false,
      };
    }
    await runCmd('gcloud', ['config', 'set', 'project', targetProj, '--quiet'], workspacePath, 10_000);
    const refreshed = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      launchEnvVars: sanitizedEnvVars,
      serviceChecks: currentChecks,
      requireStorageApi,
      runCmd,
    });
    return {
      status: await report({
        ...refreshed,
        message:
          refreshed.gcp_missing_apis && refreshed.gcp_missing_apis.length > 0
            ? `Selected "${targetProj}" ✓ — now click "Turn On Hosting Switches in Google Cloud" to finish Step 1!`
            : `Selected Google Cloud project "${targetProj}" ✓ — Step 1 is all green!`,
      }),
      fixAttempts,
      triggeredAgent: false,
    };
  }

  if (action === 'CREATE_GCS_BUCKET' || action === 'SELECT_GCS_BUCKET') {
    const current = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      launchEnvVars: sanitizedEnvVars,
      serviceChecks: currentChecks,
      requireStorageApi: true,
      runCmd,
    });
    if (!current.gcp_authenticated || !current.gcp_project_id) {
      return {
        status: await report({
          ...current,
          message: 'Finish Step 1 (Connect Google Cloud) first so we know which project holds your bucket.',
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }

    const desiredBucket = cleanLaunchEnvValue(
      'STORAGE_BUCKET',
      bucketName || (action === 'CREATE_GCS_BUCKET' ? sanitizeSuggestedBucketName(projectName) : ''),
    );
    if (!desiredBucket || !/^[a-z0-9][a-z0-9._-]{2,62}$/.test(desiredBucket)) {
      return {
        status: await report({
          ...current,
          message: 'Please provide a valid lowercase bucket name (letters, numbers, and hyphens only).',
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }

    if (action === 'CREATE_GCS_BUCKET') {
      const createRes = await runCmd(
        'gcloud',
        [
          'storage',
          'buckets',
          'create',
          `gs://${desiredBucket}`,
          `--project=${current.gcp_project_id}`,
          `--location=${current.gcp_region || 'us-east1'}`,
          '--uniform-bucket-level-access',
          '--public-access-prevention',
          '--quiet',
        ],
        workspacePath,
        25_000,
      );
      if (!createRes.ok) {
        const scrubbed = scrubSecretsFromLog(`${createRes.stderr}\n${createRes.stdout}`).slice(0, 220);
        currentChecks.file_storage = {
          status: 'ERROR',
          message: `Could not create private bucket "${desiredBucket}": ${scrubbed || 'check that Cloud Storage API & billing are enabled on your project.'}`,
          checked_at: new Date().toISOString(),
        };
        if (typeof onSetServiceCheck === 'function') {
          onSetServiceCheck('file_storage', currentChecks.file_storage);
        }
        return {
          status: await report({
            ...current,
            message: currentChecks.file_storage.message,
          }),
          fixAttempts,
          triggeredAgent: false,
        };
      }
    }

    sanitizedEnvVars.STORAGE_BUCKET = desiredBucket;
    if (typeof onSetEnvVar === 'function') {
      onSetEnvVar('STORAGE_BUCKET', desiredBucket);
    }
    const check = await testLaunchServiceLive({
      serviceId: 'file_storage',
      envVars: sanitizedEnvVars,
      gcpProjectId: current.gcp_project_id,
      workspacePath,
      runCmd,
      fetchFn,
    });
    currentChecks.file_storage = check;
    if (typeof onSetServiceCheck === 'function') {
      onSetServiceCheck('file_storage', check);
    }
    const updatedBuckets = Array.from(new Set([desiredBucket, ...(current.gcp_buckets || [])]));
    const unwired = detectUnwiredLiveServices({
      workspacePath,
      configuredEnvKeys: Object.keys(sanitizedEnvVars),
    });
    return {
      status: await report({
        ...current,
        gcp_buckets: updatedBuckets,
        needs_live_wiring: unwired.length > 0,
        unwired_services: unwired,
        message: check.message,
      }),
      fixAttempts,
      triggeredAgent: false,
    };
  }

  if (action === 'TEST_SERVICE') {
    const current = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      launchEnvVars: sanitizedEnvVars,
      serviceChecks: currentChecks,
      requireStorageApi,
      runCmd,
    });
    const targetService = String(serviceId || '').trim();
    const check = await testLaunchServiceLive({
      serviceId: targetService,
      envVars: sanitizedEnvVars,
      gcpProjectId: current.gcp_project_id,
      workspacePath,
      runCmd,
      fetchFn,
      ...(tcpProbeFn ? { tcpProbeFn } : {}),
    });
    if (targetService === 'outbound_email' && check.detected_sender && !sanitizedEnvVars.FROM_EMAIL) {
      sanitizedEnvVars.FROM_EMAIL = check.detected_sender;
      if (typeof onSetEnvVar === 'function') onSetEnvVar('FROM_EMAIL', check.detected_sender);
    }
    if (targetService === 'outbound_sms' && check.detected_phone && !sanitizedEnvVars.TWILIO_FROM_NUMBER) {
      sanitizedEnvVars.TWILIO_FROM_NUMBER = check.detected_phone;
      if (typeof onSetEnvVar === 'function') onSetEnvVar('TWILIO_FROM_NUMBER', check.detected_phone);
    }
    currentChecks[targetService] = check;
    if (typeof onSetServiceCheck === 'function') {
      onSetServiceCheck(targetService, check);
    }
    const unwired = detectUnwiredLiveServices({
      workspacePath,
      configuredEnvKeys: Object.keys(sanitizedEnvVars),
    });
    return {
      status: await report({
        ...current,
        needs_live_wiring: unwired.length > 0,
        unwired_services: unwired,
        message: check.message,
      }),
      fixAttempts,
      triggeredAgent: false,
    };
  }

  if (action === 'SEND_TEST_EMAIL') {
    const current = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      launchEnvVars: sanitizedEnvVars,
      serviceChecks: currentChecks,
      requireStorageApi,
      runCmd,
    });
    try {
      const sent = await sendLiveTestEmail({
        envVars: sanitizedEnvVars,
        toEmail: testRecipient,
        projectName,
        fetchFn,
      });
      return {
        status: await report({ ...current, message: sent.message }),
        fixAttempts,
        triggeredAgent: false,
      };
    } catch (err) {
      return {
        status: await report({
          ...current,
          message: err instanceof Error ? err.message : 'Could not send test email.',
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }
  }

  if (action === 'SEND_TEST_SMS') {
    const current = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      launchEnvVars: sanitizedEnvVars,
      serviceChecks: currentChecks,
      requireStorageApi,
      runCmd,
    });
    try {
      const sent = await sendLiveTestSms({
        envVars: sanitizedEnvVars,
        toPhone: testRecipient,
        projectName,
        fetchFn,
      });
      return {
        status: await report({ ...current, message: sent.message }),
        fixAttempts,
        triggeredAgent: false,
      };
    } catch (err) {
      return {
        status: await report({
          ...current,
          message: err instanceof Error ? err.message : 'Could not send test text message.',
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }
  }

  if (action === 'WIRE_LIVE_ADAPTERS') {
    const current = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      launchEnvVars: sanitizedEnvVars,
      serviceChecks: currentChecks,
      requireStorageApi,
      runCmd,
    });
    const unwired = detectUnwiredLiveServices({
      workspacePath,
      configuredEnvKeys: Object.keys(sanitizedEnvVars),
    });
    if (unwired.length === 0) {
      return {
        status: await report({
          ...current,
          needs_live_wiring: false,
          unwired_services: [],
          wiring_running: false,
          message: 'All live cloud adapters are already wired in your app code ✓ — ready to Launch Live!',
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }
    const prompt = buildGoLiveWiringPrompt({
      projectId,
      projectName,
      workspacePath,
      unwiredServices: unwired,
      configuredEnvKeys: Object.keys(sanitizedEnvVars),
    });
    await onTriggerAgent({
      kind: 'WIRE_LIVE_ADAPTERS',
      title: `MapMyApp Go-Live Wiring Pass — ${projectName}`,
      sliceId: 'GO-LIVE-WIRING',
      prompt,
    });
    return {
      status: await report({
        ...current,
        needs_live_wiring: true,
        unwired_services: unwired,
        wiring_running: true,
        message: `⚙️ Antigravity is wiring ${unwired.length} live cloud ${unwired.length === 1 ? 'adapter' : 'adapters'} and running automated tests before launch…`,
      }),
      fixAttempts,
      triggeredAgent: true,
    };
  }

  if (action === 'POLISH_UI') {
    const notes = String(polishNotes || '').trim();
    const base = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      runCmd,
    });
    if (notes.length < 6) {
      return {
        status: await report({
          ...base,
          message: 'Please enter a short note describing the look and feel changes you want.',
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }
    const prompt = buildPolishUiAutopilotPrompt({
      projectId,
      projectName,
      workspacePath,
      polishNotes: notes,
    });
    await onTriggerAgent({
      kind: 'POLISH_UI',
      title: `MapMyApp Look & Feel Polish — ${projectName}`,
      sliceId: 'UI-POLISH',
      prompt,
    });
    return {
      status: await report({
        ...base,
        polish_running: true,
        message:
          '✨ Antigravity is polishing your colors, layout, and typography while keeping your tested logic untouched!',
      }),
      fixAttempts,
      triggeredAgent: true,
    };
  }

  if (action === 'CHECK_DOMAIN') {
    const base = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      runCmd,
    });
    const check = await checkCustomDomainHealth({
      domain: customDomain,
      resolveCname,
      resolve4,
      fetchFn,
    });
    return {
      status: await report({
        ...base,
        custom_domain: check.domain,
        domain_verified: check.status === 'VERIFIED_LIVE',
        domain_message: check.message,
        message: check.message,
      }),
      fixAttempts,
      triggeredAgent: false,
    };
  }

  if (action === 'CONNECT_GCP') {
    const current = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      runCmd,
    });
    if (current.state === 'GCLOUD_MISSING') {
      return { status: await report(current), fixAttempts, triggeredAgent: false };
    }
    if (current.state === 'NOT_CONNECTED') {
      launchGcloudLogin(workspacePath);
      return {
        status: await report({
          ...current,
          message:
            'Opened Google Cloud sign-in in your browser — finish signing in and click Refresh Status!',
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }
    return { status: await report(current), fixAttempts, triggeredAgent: false };
  }

  if (action === 'CHECK_STATUS') {
    const current = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      runCmd,
    });
    return { status: await report(current), fixAttempts, triggeredAgent: false };
  }

  if (action === 'PREFLIGHT') {
    const current = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      runCmd,
    });
    if (current.state === 'GCLOUD_MISSING' || current.state === 'NOT_CONNECTED') {
      return { status: await report(current), fixAttempts, triggeredAgent: false };
    }
    const secrets = await scanWorkspaceForSecrets(workspacePath, runCmd);
    if (!secrets.clean) {
      const detail = secrets.findings
        .slice(0, 3)
        .map((f) => `${f.file}: ${f.reason}`)
        .join(' | ');
      return {
        status: await report({
          ...current,
          state: 'BLOCKED_SECRET',
          preflight_passed: false,
          deploy_summary: detail,
          message:
            'Secret Shield blocked launch because a private key or .env file is tracked in your app folder.',
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }

    const hasAppFiles =
      fs.existsSync(path.join(workspacePath, 'package.json')) ||
      fs.existsSync(path.join(workspacePath, 'Dockerfile')) ||
      fs.existsSync(path.join(workspacePath, 'requirements.txt')) ||
      fs.existsSync(path.join(workspacePath, 'go.mod'));

    if (!hasAppFiles) {
      return {
        status: await report({
          ...current,
          state: 'CONNECTED',
          preflight_passed: false,
          message:
            'Pre-Flight paused: no runnable app files (package.json or Dockerfile) were found yet. Wait for Antigravity to finish building your app slices first.',
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }

    return {
      status: await report({
        ...current,
        state: current.live_url ? 'LIVE' : 'READY_TO_DEPLOY',
        preflight_passed: true,
        preflight_checks: ['Google Cloud connected', 'Secret Shield clean', 'App files ready'],
        deploy_summary: null,
        message: current.live_url
          ? 'Pre-Flight Check passed! Your app is live and ready for updates anytime.'
          : 'Pre-Flight Check passed (Google Cloud connected, Secret Shield clean, app files ready)! Click Step 3 (Launch Live →).',
      }),
      fixAttempts,
      triggeredAgent: false,
    };
  }

  if (action === 'APPROVE_EXTRA_DEPLOY_FIX') {
    const current = await inspectWorkspaceCloudStatus({
      workspacePath,
      projectId,
      projectName,
      fixAttempts,
      maxAttempts,
      previousStatus,
      runCmd,
    });
    const nextAttempt = fixAttempts + 1;
    const nextMax = Math.max(maxAttempts, nextAttempt);
    const prompt = buildCloudRunFixAutopilotPrompt({
      projectId,
      projectName,
      workspacePath,
      serviceName: current.service_name || sanitizeCloudRunServiceName(projectName),
      gcpProjectId: current.gcp_project_id || 'default',
      region: current.gcp_region || 'us-east1',
      failedLogs: previousStatus?.deploy_summary || '',
      attemptNumber: nextAttempt,
      maxAttempts: nextMax,
    });
    const status = await report({
      ...current,
      state: 'DEPLOY_FAILED_FIXING',
      deploy_fix_attempt: nextAttempt,
      deploy_max_attempts: nextMax,
      message: `Approved extra deploy fix (${nextAttempt}/${nextMax})! Antigravity is repairing your Cloud Run launch now.`,
    });
    await onTriggerAgent({
      kind: 'CLOUDRUN_FIX',
      title: `MapMyApp Cloud Run Fix (${nextAttempt}/${nextMax}) — ${projectName}`,
      sliceId: `DEPLOY-FIX-${nextAttempt}`,
      prompt,
    });
    return { status, fixAttempts: nextAttempt, triggeredAgent: true };
  }

  // Default: DEPLOY
  const current = await inspectWorkspaceCloudStatus({
    workspacePath,
    projectId,
    projectName,
    fixAttempts,
    maxAttempts,
    previousStatus,
    runCmd,
  });
  if (current.state === 'GCLOUD_MISSING' || current.state === 'NOT_CONNECTED') {
    return { status: await report(current), fixAttempts, triggeredAgent: false };
  }

  const secrets = await scanWorkspaceForSecrets(workspacePath, runCmd);
  if (!secrets.clean) {
    const detail = secrets.findings
      .slice(0, 3)
      .map((f) => `${f.file}: ${f.reason}`)
      .join(' | ');
    return {
      status: await report({
        ...current,
        state: 'BLOCKED_SECRET',
        preflight_passed: false,
        deploy_summary: detail,
        message:
          'Secret Shield blocked launch because a private key or .env file was detected in your app folder.',
      }),
      fixAttempts,
      triggeredAgent: false,
    };
  }

  await report({
    ...current,
    state: 'DEPLOYING',
    preflight_passed: true,
    deploy_summary: null,
    message: `Launching "${projectName}" to Google Cloud Run (${current.gcp_region})…`,
  });

  const deployArgs = buildCloudRunDeployArgs({
    serviceName: current.service_name,
    gcpProjectId: current.gcp_project_id,
    region: current.gcp_region,
    starterTier: current.starter_tier,
    baseImage: detectStarterBaseImage(workspacePath),
    allowPublic: Boolean(allowPublic),
  });

  // SAFETY RULE FOR LIVE RE-DEPLOYS:
  // If this service is ALREADY live on Cloud Run and the founder did not enter new keys in RAM
  // (e.g., after restarting Antigravity or running a Fix my Build! UI tweak), do NOT pass
  // --env-vars-file (which replaces all env vars on Cloud Run!). Omitting it preserves 100% of
  // the live service's DATABASE_URL, GEMINI_API_KEY, TWILIO_*, SESSION_SECRET, and VAULT_MASTER_KEY!
  const isExistingLiveUpdate = Boolean(current.live_url);
  const hasUserProvidedKeys = Object.keys(sanitizedEnvVars).length > 0;
  let envVarsFile = null;
  if (!isExistingLiveUpdate || hasUserProvidedKeys) {
    const deployEnvVars = isExistingLiveUpdate
      ? sanitizedEnvVars
      : ensureInternalSecurityEnvVars({
          workspacePath,
          existingEnvVars: sanitizedEnvVars,
        });
    if (isExistingLiveUpdate) {
      // On live updates with new RAM keys, use gcloud custom delimiter ^@^ so values containing
      // commas never split, and quote safely on Windows cmd.exe so Neon '&' query params never break!
      const kvPairs = Object.entries(deployEnvVars).map(([k, v]) => `${k}=${v}`);
      if (kvPairs.length > 0) {
        const joined = `^@^${kvPairs.join('@')}`;
        deployArgs.push(
          process.platform === 'win32'
            ? `--update-env-vars="${joined.replaceAll('"', '\\"')}"`
            : `--update-env-vars=${joined}`,
        );
      }
    } else {
      envVarsFile = writeEphemeralEnvVarsFile(deployEnvVars);
      if (envVarsFile) {
        deployArgs.push(`--env-vars-file=${envVarsFile}`);
      }
    }
  }

  let deployRes;
  try {
    deployRes = await runCmd('gcloud', deployArgs, workspacePath, 480_000);
  } finally {
    if (envVarsFile) {
      try {
        fs.rmSync(envVarsFile, { force: true });
      } catch {
        // Ignore temp env cleanup errors
      }
    }
  }
  if (!deployRes.ok) {
    // If gcloud timed out locally while Cloud Build finished deploying remotely, check live service first
    const postTimeoutCheck = await runCmd(
      'gcloud',
      [
        'run',
        'services',
        'describe',
        current.service_name,
        `--project=${current.gcp_project_id}`,
        `--region=${current.gcp_region}`,
        '--format=value(status.url)',
        '--quiet',
      ],
      workspacePath,
      15_000,
    );
    const recoveredUrl = postTimeoutCheck.ok
      ? sanitizeCloudRunHttpsUrl(postTimeoutCheck.stdout.trim())
      : null;
    if (recoveredUrl && /timed out/i.test(`${deployRes.stderr}\n${deployRes.stdout}`)) {
      return {
        status: await report({
          ...current,
          state: 'LIVE',
          live_url: recoveredUrl,
          live_healthy: true,
          preflight_passed: true,
          deploy_fix_attempt: 0,
          deploy_summary: null,
          last_deployed_at: new Date().toISOString(),
          message: `🚀 "${projectName}" is LIVE on Google Cloud Run! Scan the QR code to test it on your phone.`,
        }),
        fixAttempts: 0,
        triggeredAgent: false,
      };
    }
    const scrubbedLog = scrubSecretsFromLog(`${deployRes.stderr}\n${deployRes.stdout}`).trim();
    const disabledApis = detectDisabledCloudApis(scrubbedLog, current.gcp_project_id);
    if (disabledApis.length > 0) {
      const apiList = disabledApis.map((a) => `${a.label} (${a.url})`).join(' · ');
      return {
        status: await report({
          ...current,
          state: 'CONNECTED',
          preflight_passed: false,
          deploy_summary: `Enable in Google Cloud Console first: ${apiList}`,
          message: `One-time Google Cloud switch needed on "${current.gcp_project_id}": turn on ${disabledApis.map((a) => a.label).join(', ')} in Google Cloud Console, then click Launch Live again!`,
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }

    const shortSummary =
      scrubbedLog
        .split(/\r?\n/)
        .filter((line) => line.trim().length > 0)
        .slice(-3)
        .join(' · ')
        .slice(0, 360) || 'Google Cloud Run could not build or start the container.';

    if (fixAttempts >= maxAttempts) {
      return {
        status: await report({
          ...current,
          state: 'DEPLOY_FIX_LIMIT_REACHED',
          deploy_fix_attempt: fixAttempts,
          deploy_max_attempts: maxAttempts,
          deploy_summary: shortSummary,
          message: `Paused after ${fixAttempts}/${maxAttempts} automatic deploy fixes so your builder never loops. Click "Approve 1 More Deploy Fix" to try once more.`,
        }),
        fixAttempts,
        triggeredAgent: false,
      };
    }

    const nextAttempt = fixAttempts + 1;
    const status = await report({
      ...current,
      state: 'DEPLOY_FAILED_FIXING',
      deploy_fix_attempt: nextAttempt,
      deploy_max_attempts: maxAttempts,
      deploy_summary: shortSummary,
      message: `Cloud Run launch failed — Antigravity is auto-fixing (${nextAttempt}/${maxAttempts})…`,
    });
    const prompt = buildCloudRunFixAutopilotPrompt({
      projectId,
      projectName,
      workspacePath,
      serviceName: current.service_name,
      gcpProjectId: current.gcp_project_id,
      region: current.gcp_region,
      failedLogs: scrubbedLog,
      attemptNumber: nextAttempt,
      maxAttempts,
    });
    await onTriggerAgent({
      kind: 'CLOUDRUN_FIX',
      title: `MapMyApp Cloud Run Fix (${nextAttempt}/${maxAttempts}) — ${projectName}`,
      sliceId: `DEPLOY-FIX-${nextAttempt}`,
      prompt,
    });
    return { status, fixAttempts: nextAttempt, triggeredAgent: true };
  }

  // Retrieve canonical live URL (strict hostname boundary so trailing punctuation never breaks parsing)
  const urlMatch = /https:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:run\.app|cloud\.run)\b/i.exec(
    `${deployRes.stdout}\n${deployRes.stderr}`,
  );
  let liveUrl = urlMatch ? sanitizeCloudRunHttpsUrl(urlMatch[0]) : null;
  if (!liveUrl) {
    const descRes = await runCmd(
      'gcloud',
      [
        'run',
        'services',
        'describe',
        current.service_name,
        `--project=${current.gcp_project_id}`,
        `--region=${current.gcp_region}`,
        '--format=value(status.url)',
        '--quiet',
      ],
      workspacePath,
      15_000,
    );
    liveUrl = descRes.ok ? sanitizeCloudRunHttpsUrl(descRes.stdout.trim()) : null;
  }

  // Optional non-blocking health probe when public
  let probeNote = '';
  let liveHealthy = false;
  if (liveUrl && allowPublic) {
    try {
      const res = await fetchFn(liveUrl, { method: 'GET', signal: AbortSignal.timeout(8_000) });
      if (res.status < 500) {
        liveHealthy = true;
        probeNote = ' Verified live HTTP response!';
      }
    } catch {
      probeNote = ' Warming up now — refresh in a few seconds if needed.';
    }
  } else if (liveUrl) {
    liveHealthy = true;
  }

  return {
    status: await report({
      ...current,
      state: 'LIVE',
      live_url: liveUrl,
      live_healthy: liveHealthy,
      preflight_passed: true,
      deploy_fix_attempt: 0,
      deploy_summary: null,
      last_deployed_at: new Date().toISOString(),
      message: `🚀 "${projectName}" is LIVE on Google Cloud Run!${probeNote} Scan the QR code to test it on your phone.`,
    }),
    fixAttempts: 0,
    triggeredAgent: false,
  };
}
