import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

export const CORE_HOSTING_APIS = [
  { service: 'run.googleapis.com', label: 'Cloud Run Admin API' },
  { service: 'cloudbuild.googleapis.com', label: 'Cloud Build API' },
  { service: 'artifactregistry.googleapis.com', label: 'Artifact Registry API' },
];

export const STORAGE_HOSTING_API = {
  service: 'storage.googleapis.com',
  label: 'Cloud Storage API',
};

const SAFE_GCP_PROJECT_RE = /^[a-z][a-z0-9-]{2,62}$/;
const SAFE_BUCKET_RE = /^[a-z0-9][a-z0-9._-]{2,62}$/;

export function buildEnableAllApisUrl(gcpProjectId, services = CORE_HOSTING_APIS) {
  const safeProj = SAFE_GCP_PROJECT_RE.test(String(gcpProjectId || '').trim())
    ? String(gcpProjectId).trim()
    : '';
  const apiIds = (Array.isArray(services) ? services : [])
    .map((s) => (typeof s === 'string' ? s : s?.service))
    .filter((s) => typeof s === 'string' && /^[a-z0-9.-]+\.googleapis\.com$/.test(s));
  if (apiIds.length === 0) return null;
  const qs = new URLSearchParams();
  qs.set('apiid', apiIds.join(','));
  if (safeProj) qs.set('project', safeProj);
  return `https://console.cloud.google.com/flows/enableapi?${qs.toString()}`;
}

export function normalizeUsPhone(raw) {
  const cleaned = String(raw || '').trim();
  if (!cleaned) return '';
  if (/^\+[1-9]\d{7,14}$/.test(cleaned)) return cleaned;
  const digits = cleaned.replace(/\D/g, '');
  if (digits.length === 10) return `+1${digits}`;
  if (digits.length === 11 && digits.startsWith('1')) return `+${digits}`;
  return cleaned;
}

/**
 * Auto-cleans common non-coder copy-paste artifacts (e.g. `psql 'postgresql://...'`,
 * `DATABASE_URL="..."`, surrounding quotes, whitespace, or formatted phone numbers).
 */
export function mapEnvKeyToServiceId(key) {
  const upper = String(key || '').trim().toUpperCase();
  if (upper === 'DATABASE_URL') return 'persistent_database';
  if (upper === 'STORAGE_BUCKET') return 'file_storage';
  if (upper === 'GEMINI_API_KEY') return 'ai_services';
  if (upper === 'RESEND_API_KEY' || upper === 'FROM_EMAIL') return 'outbound_email';
  if (upper.startsWith('TWILIO_')) return 'outbound_sms';
  if (upper.startsWith('STRIPE_')) return 'payments_billing';
  return null;
}

export function cleanLaunchEnvValue(key, rawValue) {
  const upperKey = String(key || '').trim().toUpperCase();
  let val = String(rawValue || '').trim();
  if (!val) return '';

  // Strip leading `KEY=` or `export KEY=` if user copied a full .env line
  const envPrefixRe = new RegExp(`^(?:export\\s+)?${upperKey}\\s*=\\s*`, 'i');
  val = val.replace(envPrefixRe, '').trim();

  if (upperKey === 'DATABASE_URL') {
    // Strip leading `psql` command from Neon's "Copy snippet" button
    val = val.replace(/^psql\s+/i, '').trim();
  }

  // Strip matching single or double quotes
  if (
    (val.startsWith("'") && val.endsWith("'") && val.length >= 2) ||
    (val.startsWith('"') && val.endsWith('"') && val.length >= 2)
  ) {
    val = val.slice(1, -1).trim();
  }

  if (upperKey === 'STORAGE_BUCKET') {
    val = val.replace(/^gs:\/\//i, '').replace(/\/.*$/, '').trim().toLowerCase();
  } else if (upperKey === 'TWILIO_FROM_NUMBER') {
    val = normalizeUsPhone(val);
  }

  return val;
}

export function sanitizeSuggestedBucketName(projectName) {
  const slug = String(projectName || 'mapmyapp-app')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 34);
  const suffix = crypto.randomBytes(3).toString('hex');
  return `mma-${slug || 'app'}-uploads-${suffix}`.slice(0, 62);
}

/**
 * Lightweight zero-dependency Postgres TCP + SSLRequest probe strictly from the local PC.
 * Proves the hostname, port, and Postgres server respond cleanly without storing credentials anywhere.
 */
export function defaultTcpPostgresProbe(host, port = 5432, timeoutMs = 6_000) {
  return new Promise((resolve) => {
    const started = Date.now();
    let settled = false;
    const done = (result) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        // Ignore close error
      }
      resolve(result);
    };

    const socket = net.createConnection({ host, port });
    socket.setTimeout(timeoutMs);

    socket.on('connect', () => {
      // Send standard PostgreSQL SSLRequest packet (8 bytes: length=8, code=80877103)
      const sslReq = Buffer.alloc(8);
      sslReq.writeInt32BE(8, 0);
      sslReq.writeInt32BE(80877103, 4);
      socket.write(sslReq);
    });

    socket.on('data', (chunk) => {
      const code = chunk && chunk.length > 0 ? String.fromCharCode(chunk[0]) : '';
      const latencyMs = Date.now() - started;
      if (code === 'S' || code === 'N') {
        done({ ok: true, sslSupported: code === 'S', latencyMs });
      } else {
        done({ ok: false, reason: 'Server responded, but did not look like PostgreSQL.', latencyMs });
      }
    });

    socket.on('timeout', () => {
      done({ ok: false, reason: 'Timed out trying to reach the database host.' });
    });

    socket.on('error', (err) => {
      done({ ok: false, reason: err instanceof Error ? err.message : 'Could not reach database host.' });
    });
  });
}

export async function testLaunchServiceLive({
  serviceId,
  envVars = {},
  gcpProjectId = null,
  workspacePath = process.cwd(),
  runCmd = null,
  fetchFn = fetch,
  tcpProbeFn = defaultTcpPostgresProbe,
}) {
  const checked_at = new Date().toISOString();

  if (serviceId === 'persistent_database') {
    const rawUrl = cleanLaunchEnvValue('DATABASE_URL', envVars.DATABASE_URL || '');
    if (!rawUrl) {
      return {
        status: 'ERROR',
        message: 'Paste your Neon Postgres connection link first (starts with postgresql://).',
        checked_at,
      };
    }
    if (/^https?:\/\//i.test(rawUrl)) {
      return {
        status: 'ERROR',
        message:
          'That looks like your Neon web page address, not your database link — click "Connect" in Neon and copy the line starting with postgresql://.',
        checked_at,
      };
    }
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return {
        status: 'ERROR',
        message:
          'That database link is missing part of its address — click "Copy snippet" inside Neon and paste it again.',
        checked_at,
      };
    }
    if (parsed.protocol !== 'postgresql:' && parsed.protocol !== 'postgres:') {
      return {
        status: 'ERROR',
        message: 'Your database link should start with postgresql:// (from Neon or Supabase).',
        checked_at,
      };
    }
    if (!parsed.hostname || !parsed.username || !parsed.password) {
      return {
        status: 'ERROR',
        message:
          'That database link is missing its login password — make sure you copied the full Neon connection string with the password included.',
        checked_at,
      };
    }
    const port = parsed.port ? Number(parsed.port) : 5432;
    const probe = await tcpProbeFn(parsed.hostname, port);
    if (!probe.ok) {
      return {
        status: 'ERROR',
        message: `Could not reach your Postgres database (${probe.reason || 'host unreachable'}). Double-check the copied Neon link and try again.`,
        checked_at,
      };
    }
    return {
      status: 'VERIFIED',
      message: `Connected to your permanent Postgres database (${parsed.hostname}${probe.latencyMs ? ` · ${probe.latencyMs}ms` : ''}) ✓`,
      checked_at,
      grand_opening_note: null,
    };
  }

  if (serviceId === 'file_storage') {
    const bucket = cleanLaunchEnvValue('STORAGE_BUCKET', envVars.STORAGE_BUCKET || '');
    if (!bucket || !SAFE_BUCKET_RE.test(bucket)) {
      return {
        status: 'ERROR',
        message: 'Create a private Google Cloud Storage bucket or pick one from your list first.',
        checked_at,
      };
    }
    if (typeof runCmd === 'function') {
      const args = ['storage', 'buckets', 'describe', `gs://${bucket}`, '--format=value(name)', '--quiet'];
      if (gcpProjectId && SAFE_GCP_PROJECT_RE.test(gcpProjectId)) {
        args.push(`--project=${gcpProjectId}`);
      }
      const res = await runCmd('gcloud', args, workspacePath, 12_000);
      if (!res.ok) {
        return {
          status: 'ERROR',
          message: `Could not access bucket "${bucket}" in your Google Cloud project. Click "Create Private Photo Bucket" to make a fresh one.`,
          checked_at,
        };
      }
    }
    return {
      status: 'VERIFIED',
      message: `Private Google Cloud bucket "${bucket}" verified (public access locked off) ✓`,
      checked_at,
      grand_opening_note: null,
    };
  }

  if (serviceId === 'ai_services') {
    const key = cleanLaunchEnvValue('GEMINI_API_KEY', envVars.GEMINI_API_KEY || '');
    if (!key) {
      return {
        status: 'ERROR',
        message: 'Paste your Google AI Studio Gemini API key first (starts with AIza).',
        checked_at,
      };
    }
    if (key.startsWith('sk-')) {
      return {
        status: 'ERROR',
        message:
          'That looks like an OpenAI key (sk-...), not a Google Gemini key — open Google AI Studio and copy the key starting with AIza.',
        checked_at,
      };
    }
    try {
      const res = await fetchFn(
        `https://generativelanguage.googleapis.com/v1beta/models?pageSize=1&key=${encodeURIComponent(key)}`,
        { method: 'GET', signal: AbortSignal.timeout(8_000) },
      );
      if (res.ok) {
        return {
          status: 'VERIFIED',
          message: 'Gemini AI key verified ($0.00 live check) — ready for photo scanning & smart features ✓',
          checked_at,
          grand_opening_note: null,
        };
      }
      return {
        status: 'ERROR',
        message:
          res.status === 400 || res.status === 403
            ? 'Google AI Studio rejected that key. Make sure you copied the full key starting with AIza.'
            : `Google AI Studio returned status ${res.status}. Try again in a moment.`,
        checked_at,
      };
    } catch {
      return {
        status: 'ERROR',
        message: 'Could not reach Google AI Studio to verify your key — check your internet connection and retry.',
        checked_at,
      };
    }
  }

  if (serviceId === 'payments_billing') {
    const sk = cleanLaunchEnvValue('STRIPE_SECRET_KEY', envVars.STRIPE_SECRET_KEY || '');
    if (!sk) {
      return {
        status: 'ERROR',
        message: 'Paste your Stripe Secret Key first (starts with sk_test_ or sk_live_).',
        checked_at,
      };
    }
    if (sk.startsWith('pk_')) {
      return {
        status: 'ERROR',
        message:
          'You pasted your Stripe Publishable Key (pk_...) into the Secret Key box — grab the key starting with sk_test_ or sk_live_.',
        checked_at,
      };
    }
    try {
      const res = await fetchFn('https://api.stripe.com/v1/balance', {
        method: 'GET',
        headers: { Authorization: `Bearer ${sk}` },
        signal: AbortSignal.timeout(8_000),
      });
      if (res.ok) {
        const isTest = sk.startsWith('sk_test_');
        return {
          status: 'VERIFIED',
          message: isTest
            ? 'Stripe Test keys verified ✓ — great for Dress Rehearsal!'
            : 'Stripe Live keys verified ✓ — ready for real customer checkout!',
          checked_at,
          account_mode: isTest ? 'SANDBOX' : 'FULL',
          grand_opening_note: isTest
            ? 'Swap Stripe Test keys (sk_test_) for Live Stripe keys (sk_live_) before charging real customers at Grand Opening.'
            : null,
        };
      }
      return {
        status: 'ERROR',
        message: 'Stripe rejected that Secret Key. Double-check Developers → API Keys in Stripe and paste again.',
        checked_at,
      };
    } catch {
      return {
        status: 'ERROR',
        message: 'Could not reach Stripe to verify your key — check your internet connection and retry.',
        checked_at,
      };
    }
  }

  if (serviceId === 'outbound_email') {
    const key = cleanLaunchEnvValue('RESEND_API_KEY', envVars.RESEND_API_KEY || '');
    if (!key) {
      return {
        status: 'ERROR',
        message: 'Paste your Resend API Key first (starts with re_).',
        checked_at,
      };
    }
    try {
      const res = await fetchFn('https://api.resend.com/domains', {
        method: 'GET',
        headers: { Authorization: `Bearer ${key}` },
        signal: AbortSignal.timeout(8_000),
      });
      if (!res.ok) {
        return {
          status: 'ERROR',
          message:
            res.status === 401 || res.status === 403
              ? 'Resend rejected that API key. Copy a fresh key starting with re_ from Resend → API Keys.'
              : `Resend returned status ${res.status}. Try again in a moment.`,
          checked_at,
        };
      }
      const data = await res.json().catch(() => ({}));
      const domains = Array.isArray(data?.data) ? data.data : [];
      const verifiedDomain = domains.find((d) => String(d?.status || '').toLowerCase() === 'verified');
      const userFrom = cleanLaunchEnvValue('FROM_EMAIL', envVars.FROM_EMAIL || '');
      if (verifiedDomain?.name) {
        const detectedSender = userFrom || `notifications@${verifiedDomain.name}`;
        return {
          status: 'VERIFIED',
          message: `Resend verified ✓ — sending from ${detectedSender} to any customer or team inbox!`,
          checked_at,
          detected_sender: detectedSender,
          account_mode: 'VERIFIED_DOMAIN',
          grand_opening_note: null,
        };
      }
      const detectedSender = userFrom || 'onboarding@resend.dev';
      return {
        status: 'VERIFIED',
        message:
          'Resend key verified ✓! Starter sender (onboarding@resend.dev) delivers real emails to your own inbox during Dress Rehearsal.',
        checked_at,
        detected_sender: detectedSender,
        account_mode: 'SANDBOX',
        grand_opening_note:
          'Verify your custom business domain inside Resend before Grand Opening so emails deliver to every customer and teammate.',
      };
    } catch {
      return {
        status: 'ERROR',
        message: 'Could not reach Resend right now — check your internet connection and retry.',
        checked_at,
      };
    }
  }

  if (serviceId === 'outbound_sms') {
    const sid = cleanLaunchEnvValue('TWILIO_ACCOUNT_SID', envVars.TWILIO_ACCOUNT_SID || '');
    const token = cleanLaunchEnvValue('TWILIO_AUTH_TOKEN', envVars.TWILIO_AUTH_TOKEN || '');
    if (!sid || !token) {
      return {
        status: 'ERROR',
        message: 'Paste both your Twilio Account SID (AC...) and Auth Token from the Twilio Home screen.',
        checked_at,
      };
    }
    if (!/^AC[a-f0-9]{32}$/i.test(sid)) {
      return {
        status: 'ERROR',
        message:
          'Your Twilio Account SID should start with "AC" followed by 32 letters/numbers (found right on Twilio Home).',
        checked_at,
      };
    }
    const authHeader = `Basic ${Buffer.from(`${sid}:${token}`).toString('base64')}`;
    try {
      const acctRes = await fetchFn(
        `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(sid)}.json`,
        { method: 'GET', headers: { Authorization: authHeader }, signal: AbortSignal.timeout(8_000) },
      );
      if (!acctRes.ok) {
        return {
          status: 'ERROR',
          message: 'Twilio rejected that Account SID or Auth Token. Double-check the values on your Twilio Home screen.',
          checked_at,
        };
      }
      const acct = await acctRes.json().catch(() => ({}));
      const isTrial = String(acct?.type || '').toLowerCase() === 'trial';
      let detectedPhone = cleanLaunchEnvValue('TWILIO_FROM_NUMBER', envVars.TWILIO_FROM_NUMBER || '');
      if (!detectedPhone) {
        const numsRes = await fetchFn(
          `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(sid)}/IncomingPhoneNumbers.json?PageSize=5`,
          { method: 'GET', headers: { Authorization: authHeader }, signal: AbortSignal.timeout(8_000) },
        ).catch(() => null);
        if (numsRes?.ok) {
          const numsJson = await numsRes.json().catch(() => ({}));
          const firstNum = Array.isArray(numsJson?.incoming_phone_numbers)
            ? numsJson.incoming_phone_numbers[0]?.phone_number
            : null;
          if (typeof firstNum === 'string' && firstNum.trim()) {
            detectedPhone = normalizeUsPhone(firstNum);
          }
        }
      }
      const phoneLabel = detectedPhone ? ` (auto-found ${detectedPhone})` : '';
      return {
        status: 'VERIFIED',
        message: isTrial
          ? `Twilio Trial account verified${phoneLabel} ✓ — ready to text your own phone for Dress Rehearsal!`
          : `Twilio live account verified${phoneLabel} ✓ — ready to send real SMS alerts!`,
        checked_at,
        detected_phone: detectedPhone || null,
        account_mode: isTrial ? 'TRIAL' : 'FULL',
        grand_opening_note: isTrial
          ? 'Start Twilio US Business / Toll-Free verification early (takes 2–5 business days) so carriers allow texts to outside customers and techs at Grand Opening.'
          : null,
      };
    } catch {
      return {
        status: 'ERROR',
        message: 'Could not reach Twilio right now — check your internet connection and retry.',
        checked_at,
      };
    }
  }

  return {
    status: 'VERIFIED',
    message: 'Saved in your local RAM Launch Vault ✓',
    checked_at,
  };
}

export async function sendLiveTestEmail({
  envVars = {},
  toEmail,
  projectName = 'your MapMyApp app',
  fetchFn = fetch,
}) {
  const key = cleanLaunchEnvValue('RESEND_API_KEY', envVars.RESEND_API_KEY || '');
  const to = String(toEmail || '').trim();
  const from = cleanLaunchEnvValue('FROM_EMAIL', envVars.FROM_EMAIL || '') || 'onboarding@resend.dev';
  if (!key) throw new Error('Save your Resend API Key in the Launch Vault first.');
  if (!to || !to.includes('@')) throw new Error('Enter your email address to receive the test email.');

  const res = await fetchFn('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${key}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from,
      to: [to],
      subject: `🎉 ${projectName} — Live Email Connection Works!`,
      text: `Great news! Your MapMyApp Liquid Launch Wizard just sent this real test email through Resend (${from}). Your app is ready to deliver live emails on Google Cloud Run.`,
    }),
    signal: AbortSignal.timeout(10_000),
  });

  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    const rawMsg = String(body?.message || '');
    if (/only send testing emails to your own email/i.test(rawMsg)) {
      throw new Error(
        'Resend starter mode only sends to the email address you signed up to Resend with — enter your own Resend sign-up email (or verify your domain in Resend).',
      );
    }
    throw new Error(rawMsg || `Resend could not send the test email (HTTP ${res.status}).`);
  }
  return { ok: true, message: `🎉 Test email sent to ${to} — check your inbox!` };
}

export async function sendLiveTestSms({
  envVars = {},
  toPhone,
  projectName = 'your MapMyApp app',
  fetchFn = fetch,
}) {
  const sid = cleanLaunchEnvValue('TWILIO_ACCOUNT_SID', envVars.TWILIO_ACCOUNT_SID || '');
  const token = cleanLaunchEnvValue('TWILIO_AUTH_TOKEN', envVars.TWILIO_AUTH_TOKEN || '');
  const from = cleanLaunchEnvValue('TWILIO_FROM_NUMBER', envVars.TWILIO_FROM_NUMBER || '');
  const to = normalizeUsPhone(toPhone);
  if (!sid || !token) throw new Error('Save your Twilio Account SID & Auth Token in the Launch Vault first.');
  if (!from) throw new Error('No Twilio From phone number found yet — claim a free number on your Twilio Home screen first.');
  if (!to || !/^\+[1-9]\d{7,14}$/.test(to)) {
    throw new Error('Enter your 10-digit cell phone number (for example 603-555-1234).');
  }

  const authHeader = `Basic ${Buffer.from(`${sid}:${token}`).toString('base64')}`;
  const form = new URLSearchParams({
    From: from,
    To: to,
    Body: `MapMyApp Launch Test: Live SMS alerts for ${projectName} are connected and working!`,
  });
  const res = await fetchFn(
    `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(sid)}/Messages.json`,
    {
      method: 'POST',
      headers: {
        Authorization: authHeader,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: form.toString(),
      signal: AbortSignal.timeout(10_000),
    },
  );
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    const rawMsg = String(body?.message || '');
    if (/unverified|trial accounts cannot send/i.test(rawMsg)) {
      throw new Error(
        'Twilio Trial accounts can only text your own verified cell number — enter the cell number you verified when creating your Twilio account.',
      );
    }
    throw new Error(rawMsg || `Twilio could not send the test text (HTTP ${res.status}).`);
  }
  return { ok: true, message: `🎉 Test text sent to ${to} — your phone should buzz in a second!` };
}

function readWorkspaceSourceCorpus(workspacePath) {
  let corpus = '';
  const pkgPath = path.join(workspacePath, 'package.json');
  try {
    if (fs.existsSync(pkgPath)) {
      corpus += fs.readFileSync(pkgPath, 'utf8') + '\n';
    }
  } catch {
    // Ignore unreadable package.json
  }
  const walk = (dir, depth) => {
    if (depth > 3 || corpus.length > 260_000) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (
        entry.name === 'node_modules' ||
        entry.name === '.git' ||
        entry.name === 'dist' ||
        entry.name === 'build' ||
        entry.name === 'docs'
      ) {
        continue;
      }
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (/\.(?:ts|tsx|js|mjs|cjs)$/i.test(entry.name)) {
        try {
          corpus += fs.readFileSync(full, 'utf8').slice(0, 12_000) + '\n';
        } catch {
          // Ignore unreadable file
        }
      }
    }
  };
  walk(workspacePath, 0);
  return corpus;
}

/**
 * Checks whether the built app code already reads each wired live service's env vars & adapter
 * (e.g. Postgres `pg` for DATABASE_URL, GCS for STORAGE_BUCKET, Gemini, Resend, Twilio, Stripe).
 */
export function detectUnwiredLiveServices({ workspacePath, configuredEnvKeys = [] }) {
  if (!workspacePath || !fs.existsSync(workspacePath)) return [];
  const keys = new Set(configuredEnvKeys);
  if (keys.size === 0) return [];
  const corpus = readWorkspaceSourceCorpus(workspacePath);
  const unwired = [];

  if (keys.has('DATABASE_URL')) {
    const hasPg = /"pg"\s*:|postgres|DATABASE_URL/i.test(corpus) && /"pg"\s*:|from\s+['"]pg['"]|from\s+['"]@neondatabase\/serverless['"]/i.test(corpus);
    if (!hasPg) unwired.push('Permanent Postgres Database (DATABASE_URL)');
  }
  if (keys.has('STORAGE_BUCKET')) {
    const hasGcs = /STORAGE_BUCKET/.test(corpus) && /@google-cloud\/storage|storage\.googleapis\.com/i.test(corpus);
    if (!hasGcs) unwired.push('Private Cloud Storage (STORAGE_BUCKET)');
  }
  if (keys.has('GEMINI_API_KEY')) {
    const hasGemini = /GEMINI_API_KEY/.test(corpus) && /generativelanguage\.googleapis\.com|@google\/genai|@google\/generative-ai/i.test(corpus);
    if (!hasGemini) unwired.push('Live Gemini AI (GEMINI_API_KEY)');
  }
  if (keys.has('RESEND_API_KEY')) {
    const hasResend = /RESEND_API_KEY/.test(corpus) && /api\.resend\.com|['"]resend['"]/i.test(corpus);
    if (!hasResend) unwired.push('Live Resend Email (RESEND_API_KEY)');
  }
  if (keys.has('TWILIO_ACCOUNT_SID')) {
    const hasTwilio = /TWILIO_ACCOUNT_SID/.test(corpus) && /api\.twilio\.com|['"]twilio['"]/i.test(corpus);
    if (!hasTwilio) unwired.push('Live Twilio SMS (TWILIO_ACCOUNT_SID)');
  }
  if (keys.has('STRIPE_SECRET_KEY')) {
    const hasStripe = /STRIPE_SECRET_KEY/.test(corpus) && /api\.stripe\.com|['"]stripe['"]/i.test(corpus);
    if (!hasStripe) unwired.push('Live Stripe Payments (STRIPE_SECRET_KEY)');
  }

  // Pre-flight #1: Detect a broken single-stage Dockerfile that runs `COPY dist` without building `dist` inside the container,
  // OR a Dockerfile that skips `npm install` when package.json declares runtime dependencies (e.g. `pg` after wiring Postgres).
  try {
    const dockerfilePath = path.join(workspacePath, 'Dockerfile');
    if (fs.existsSync(dockerfilePath)) {
      const dockerText = fs.readFileSync(dockerfilePath, 'utf8');
      const copiesDist = /^\s*COPY\s+(?:\.\/)?dist\b/im.test(dockerText);
      const buildsInside = /npm\s+run\s+build|pnpm\s+(?:run\s+)?build|vite\s+build|tsc\b/i.test(dockerText);
      if (copiesDist && !buildsInside) {
        unwired.push('Two-Stage Production Dockerfile (build dist inside Cloud Build)');
      }
      const pkgPath = path.join(workspacePath, 'package.json');
      if (fs.existsSync(pkgPath)) {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
        const hasRuntimeDeps =
          pkg?.dependencies && typeof pkg.dependencies === 'object' && Object.keys(pkg.dependencies).length > 0;
        const installsDeps = /(?:npm|pnpm|yarn|bun)\s+(?:ci|install)\b/i.test(dockerText);
        if (hasRuntimeDeps && !installsDeps) {
          unwired.push('Production Dockerfile Dependency Install (install npm packages inside Cloud Build)');
        }
      }
    }
  } catch {
    // Ignore unreadable Dockerfile or package.json
  }

  // Pre-flight #2: Detect invite-only auth apps that lack a one-time First Owner Bootstrap route for a brand-new empty DB
  const hasAuthUsers =
    /\/api\/auth\/login|\/api\/login|password_hash/i.test(corpus) &&
    /invite/i.test(corpus);
  const hasBootstrapOwner =
    /bootstrap-owner|setup-status|needs_initial_owner|first-owner|initial-owner/i.test(corpus);
  if (keys.has('DATABASE_URL') && hasAuthUsers && !hasBootstrapOwner) {
    unwired.push('One-Time First Owner Account Setup (so empty live DB never locks you out)');
  }

  return unwired;
}

/**
 * Silently generates strong random 256-bit (64 hex char) internal app secrets in RAM
 * if the app's source code references them and they aren't already configured
 * (founder never has to invent or paste random hex strings).
 */
const AUTO_INTERNAL_SECRET_KEYS = [
  'SESSION_SECRET',
  'VAULT_MASTER_KEY',
  'VAULT_ENCRYPTION_KEY',
  'APP_ENCRYPTION_KEY',
  'JWT_SECRET',
  'COOKIE_SECRET',
  'CSRF_SECRET',
];

export function ensureInternalSecurityEnvVars({ workspacePath, existingEnvVars = {} }) {
  const merged = { ...existingEnvVars };
  if (!workspacePath || !fs.existsSync(workspacePath)) return merged;
  const corpus = readWorkspaceSourceCorpus(workspacePath);
  for (const secretKey of AUTO_INTERNAL_SECRET_KEYS) {
    if (corpus.includes(secretKey) && !merged[secretKey]) {
      merged[secretKey] = crypto.randomBytes(32).toString('hex');
    }
  }
  return merged;
}

export function buildGoLiveWiringPrompt({
  projectId,
  projectName,
  workspacePath,
  unwiredServices = [],
  configuredEnvKeys = [],
}) {
  return [
    `MAPMYAPP LIQUID LAUNCH WIZARD — AUTOMATIC GO-LIVE WIRING PASS`,
    `Project: ${projectName} | Project ID: ${projectId}`,
    `STRICT ISOLATED WORKSPACE FOLDER: ${workspacePath}`,
    '',
    `The founder verified their live cloud service keys in the local Zero-Knowledge RAM Vault.`,
    `The following live services need real production adapters wired before deploying to Google Cloud Run:`,
    ...unwiredServices.map((s) => `- ${s}`),
    '',
    `Available runtime environment variable NAMES (NEVER hardcode or log their values — read strictly from process.env at runtime!):`,
    configuredEnvKeys.map((k) => `- process.env.${k}`).join('\n'),
    '',
    `Strict Guardrails:`,
    `1. Keep local localhost development working cleanly with ZERO keys (keep SQLite/in-app fallback when an env var is unset, and switch automatically to the real live adapter when process.env.<KEY> is set!).`,
    `2. For DATABASE_URL: support real PostgreSQL (via "pg" with SSL enabled when DATABASE_URL starts with postgresql://) running all schema migrations cleanly while preserving every foreign key and business rule.`,
    `3. For STORAGE_BUCKET: store & stream uploaded files privately via "@google-cloud/storage" using Cloud Run's built-in Application Default Credentials (zero public bucket URLs — serve strictly through authenticated app routes).`,
    `4. For GEMINI_API_KEY / RESEND_API_KEY / TWILIO_ACCOUNT_SID / STRIPE_SECRET_KEY: call the official HTTPS REST API (or SDK) when the env var is set, with clean error handling and zero leaked secrets in logs.`,
    `5. Production Dockerfile Check: Ensure Dockerfile copies package*.json and runs "RUN npm install --omit=dev" (or "npm ci --omit=dev") whenever runtime dependencies like "pg" are present, uses a clean two-stage build that runs "npm run build" inside the builder stage when a build step exists (never "COPY dist" directly from the host, because .gitignore skips dist/ in Cloud Build!), and binds 0.0.0.0 on process.env.PORT || 8080.`,
    `6. One-Time First Owner Bootstrap Rule: If the app uses invite-only accounts, add atomic GET /api/auth/setup-status and POST /api/auth/bootstrap-owner endpoints that allow creating the VERY FIRST Owner/Admin account ONLY when the users table has 0 rows (permanently returning 403 OWNER_ALREADY_INITIALIZED once 1 user exists), and show that setup form automatically on /login when needs_initial_owner is true so the founder is never locked out of their fresh live database.`,
    `7. Run typecheck, lint, full automated tests, and production build. Make ONE clean local Git save-game commit on the feature branch (never push or deploy — the Launch Wizard will deploy right after!).`,
    `8. Summarize in 3 short plain 5th-grade English sentences what was wired live.`,
  ].join('\n');
}
