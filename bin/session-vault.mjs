import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const ENTROPY_LABEL = 'MapMyApp-Control-Plane-Session-V1';
const MAC_KEYCHAIN_SERVICE = 'mapmyapp-control-plane';

function runProcessWithStdin(bin, args, stdinText = '', timeoutMs = 10_000) {
  return new Promise((resolve) => {
    try {
      const child = spawn(bin, args, {
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
      });
      let stdout = '';
      let stderr = '';
      let settled = false;
      const done = (result) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(result);
      };
      const timer = setTimeout(() => {
        try {
          child.kill();
        } catch {
          // Ignore kill failure
        }
        done({ ok: false, stdout, stderr: 'TIMEOUT' });
      }, timeoutMs);

      child.stdout?.on('data', (chunk) => {
        stdout += String(chunk || '');
      });
      child.stderr?.on('data', (chunk) => {
        stderr += String(chunk || '');
      });
      child.on('error', (err) => {
        done({ ok: false, stdout, stderr: err instanceof Error ? err.message : String(err) });
      });
      child.on('close', (code) => {
        done({ ok: code === 0, stdout: stdout.trim(), stderr: stderr.trim() });
      });
      if (stdinText) {
        child.stdin?.write(stdinText, 'utf8');
      }
      child.stdin?.end();
    } catch (err) {
      resolve({ ok: false, stdout: '', stderr: err instanceof Error ? err.message : String(err) });
    }
  });
}

function normalizeOriginKey(baseUrl) {
  try {
    return new URL(baseUrl).origin.toLowerCase();
  } catch {
    return String(baseUrl || '').trim().toLowerCase();
  }
}

function validateSessionRecord(raw, expectedBaseUrl) {
  if (!raw || typeof raw !== 'object') return null;
  const cookiePair = typeof raw.cookiePair === 'string' ? raw.cookiePair.trim() : '';
  const csrfToken = typeof raw.csrfToken === 'string' ? raw.csrfToken.trim() : '';
  if (!cookiePair || !cookiePair.includes('=') || !csrfToken) return null;
  if (expectedBaseUrl && raw.baseUrl) {
    if (normalizeOriginKey(raw.baseUrl) !== normalizeOriginKey(expectedBaseUrl)) {
      return null;
    }
  }
  const account =
    raw.account && typeof raw.account === 'object'
      ? {
          displayName: String(raw.account.displayName || 'MapMyApp Founder'),
          email: String(raw.account.email || ''),
          expiresAt: typeof raw.account.expiresAt === 'string' ? raw.account.expiresAt : null,
        }
      : { displayName: 'MapMyApp Founder', email: '', expiresAt: null };
  return {
    cookiePair,
    csrfToken,
    account,
    baseUrl: normalizeOriginKey(raw.baseUrl || expectedBaseUrl || ''),
    savedAt: typeof raw.savedAt === 'string' ? raw.savedAt : new Date().toISOString(),
  };
}

/**
 * OS-encrypted session lockbox (Windows DPAPI CurrentUser / macOS Keychain).
 * Zero plain-text secrets are ever written to disk or passed via command-line arguments.
 * On unsupported platforms, degrades safely to memory-only (no-op).
 */
export function createOsSessionVault({
  dataDir,
  baseUrl = '',
  platform = process.platform,
  runProc = runProcessWithStdin,
} = {}) {
  const encPath = dataDir ? path.join(dataDir, 'session.dpapi.enc') : null;
  const expectedOrigin = normalizeOriginKey(baseUrl);
  const macAccountKey = `session:${expectedOrigin || 'default'}`;
  let saveQueue = Promise.resolve(true);

  async function saveInternal(session) {
    const valid = validateSessionRecord(
      { ...session, baseUrl: expectedOrigin || session?.baseUrl || '' },
      expectedOrigin,
    );
    if (!valid) return false;
    const payloadB64 = Buffer.from(JSON.stringify(valid), 'utf8').toString('base64');

    if (platform === 'win32' && encPath) {
      const psScript = [
        'Add-Type -AssemblyName System.Security',
        '$rawB64 = [Console]::In.ReadToEnd().Trim()',
        'if (-not $rawB64) { exit 1 }',
        '$bytes = [Convert]::FromBase64String($rawB64)',
        `$entropy = [Text.Encoding]::UTF8.GetBytes('${ENTROPY_LABEL}')`,
        '$enc = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
        '[Console]::Out.Write([Convert]::ToBase64String($enc))',
      ].join('; ');
      const res = await runProc(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', psScript],
        payloadB64,
        15_000,
      );
      if (!res.ok || !res.stdout) return false;
      const tmpPath = `${encPath}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`;
      try {
        fs.mkdirSync(path.dirname(encPath), { recursive: true });
        fs.writeFileSync(tmpPath, res.stdout.trim(), { encoding: 'utf8', mode: 0o600 });
        fs.renameSync(tmpPath, encPath);
        return true;
      } catch {
        try {
          fs.rmSync(tmpPath, { force: true });
        } catch {
          // Ignore temp cleanup
        }
        return false;
      }
    }

    if (platform === 'darwin') {
      // Pass command via stdin to `security -i` so the token never appears in `ps` argv!
      const safeAccount = macAccountKey.replace(/[^a-zA-Z0-9:._/-]/g, '_');
      const cmdLine = `add-generic-password -U -s "${MAC_KEYCHAIN_SERVICE}" -a "${safeAccount}" -w "${payloadB64}"\n`;
      const res = await runProc('security', ['-i'], cmdLine, 12_000);
      return Boolean(res.ok);
    }

    return false;
  }

  function save(session) {
    saveQueue = saveQueue.catch(() => false).then(() => saveInternal(session));
    return saveQueue;
  }

  async function load() {
    if (platform === 'win32' && encPath) {
      if (!fs.existsSync(encPath)) return null;
      let cipherB64 = '';
      try {
        cipherB64 = fs.readFileSync(encPath, 'utf8').trim();
      } catch {
        return null;
      }
      if (!cipherB64) return null;
      const psScript = [
        'Add-Type -AssemblyName System.Security',
        '$encB64 = [Console]::In.ReadToEnd().Trim()',
        'if (-not $encB64) { exit 1 }',
        '$enc = [Convert]::FromBase64String($encB64)',
        `$entropy = [Text.Encoding]::UTF8.GetBytes('${ENTROPY_LABEL}')`,
        '$plain = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
        '[Console]::Out.Write([Convert]::ToBase64String($plain))',
      ].join('; ');
      let res = await runProc(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', psScript],
        cipherB64,
        15_000,
      );
      if (!res.ok || !res.stdout) {
        res = await runProc(
          'powershell.exe',
          ['-NoProfile', '-NonInteractive', '-Command', psScript],
          cipherB64,
          15_000,
        );
      }
      if (!res.ok || !res.stdout) return null;
      try {
        const jsonText = Buffer.from(res.stdout.trim(), 'base64').toString('utf8');
        return validateSessionRecord(JSON.parse(jsonText), expectedOrigin);
      } catch {
        return null;
      }
    }

    if (platform === 'darwin') {
      const safeAccount = macAccountKey.replace(/[^a-zA-Z0-9:._/-]/g, '_');
      const res = await runProc(
        'security',
        ['find-generic-password', '-s', MAC_KEYCHAIN_SERVICE, '-a', safeAccount, '-w'],
        '',
        10_000,
      );
      if (!res.ok || !res.stdout) return null;
      try {
        const jsonText = Buffer.from(res.stdout.trim(), 'base64').toString('utf8');
        return validateSessionRecord(JSON.parse(jsonText), expectedOrigin);
      } catch {
        return null;
      }
    }

    return null;
  }

  async function clear() {
    if (platform === 'win32' && encPath) {
      try {
        fs.rmSync(encPath, { force: true });
        fs.rmSync(`${encPath}.tmp`, { force: true });
      } catch {
        // Ignore cleanup errors
      }
      return true;
    }

    if (platform === 'darwin') {
      const safeAccount = macAccountKey.replace(/[^a-zA-Z0-9:._/-]/g, '_');
      await runProc(
        'security',
        ['delete-generic-password', '-s', MAC_KEYCHAIN_SERVICE, '-a', safeAccount],
        '',
        8_000,
      );
      return true;
    }

    return false;
  }

  return {
    supported: platform === 'win32' || platform === 'darwin',
    save,
    load,
    clear,
  };
}
