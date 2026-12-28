import crypto from 'node:crypto';
import http from 'node:http';

const DEFAULT_TIMEOUT_MS = 30_000;

function extractCookiePair(setCookieHeader, currentPair = null) {
  if (!setCookieHeader) return null;
  const list = Array.isArray(setCookieHeader)
    ? setCookieHeader.map((item) => String(item || ''))
    : [String(setCookieHeader)];
  const pairs = list
    .map((raw) => raw.split(';', 1)[0]?.trim() || '')
    .filter((pair) => pair.includes('='));
  if (pairs.length === 0) return null;
  const existingName =
    typeof currentPair === 'string' && currentPair.includes('=')
      ? currentPair.split('=', 1)[0].trim().toLowerCase()
      : null;
  if (existingName) {
    const exact = pairs.find((p) => p.split('=', 1)[0].trim().toLowerCase() === existingName);
    if (exact) return exact;
  }
  const sessionMatch = pairs.find((p) => /(?:mma|session|sid)/i.test(p.split('=', 1)[0]));
  return sessionMatch || pairs[0];
}

function escapeHtml(text) {
  return String(text || '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

export class MapMyAppCloudClient {
  #baseUrl;
  #origin;
  #cookiePair = null;
  #csrfToken = null;
  #account = null;
  #pendingLogin = null;
  #refreshPromise = null;
  #listProjectsPromise = null;
  #lastProjectsCache = { atMs: 0, items: [] };
  #onSessionUpdated = null;
  #onSessionExpired = null;

  constructor(baseUrl, options = {}) {
    const parsed = new URL(baseUrl);
    this.#baseUrl = parsed.origin;
    this.#origin = parsed.origin;
    if (typeof options.onSessionUpdated === 'function') {
      this.#onSessionUpdated = options.onSessionUpdated;
    }
    if (typeof options.onSessionExpired === 'function') {
      this.#onSessionExpired = options.onSessionExpired;
    }
  }

  get baseUrl() {
    return this.#baseUrl;
  }

  isSignedIn() {
    return Boolean(this.#cookiePair && this.#csrfToken);
  }

  getAccount() {
    return this.#account ? { ...this.#account } : null;
  }

  exportSession() {
    if (!this.isSignedIn()) return null;
    return {
      baseUrl: this.#baseUrl,
      cookiePair: this.#cookiePair,
      csrfToken: this.#csrfToken,
      account: this.getAccount(),
      savedAt: new Date().toISOString(),
    };
  }

  hydrateSession(session) {
    if (!session || typeof session.cookiePair !== 'string' || typeof session.csrfToken !== 'string') {
      return false;
    }
    const cookiePair = session.cookiePair.trim();
    const csrfToken = session.csrfToken.trim();
    if (!cookiePair || !cookiePair.includes('=') || !csrfToken) return false;
    this.#cookiePair = cookiePair;
    this.#csrfToken = csrfToken;
    this.#account = session.account ? { ...session.account } : { displayName: 'MapMyApp Founder', email: '', expiresAt: null };
    return true;
  }

  #notifySessionUpdated() {
    if (!this.#onSessionUpdated || !this.isSignedIn()) return;
    try {
      void Promise.resolve(this.#onSessionUpdated(this.exportSession())).catch(() => undefined);
    } catch {
      // Non-fatal
    }
  }

  #notifySessionExpired(reason = 'EXPIRED') {
    this.#cookiePair = null;
    this.#csrfToken = null;
    this.#account = null;
    if (!this.#onSessionExpired) return;
    try {
      void Promise.resolve(this.#onSessionExpired(reason)).catch(() => undefined);
    } catch {
      // Non-fatal
    }
  }

  clearMemorySession() {
    this.#cookiePair = null;
    this.#csrfToken = null;
    this.#account = null;
    this.cancelPendingLogin();
  }

  cancelPendingLogin() {
    if (this.#pendingLogin?.server) {
      try {
        this.#pendingLogin.server.close();
      } catch {
        // Ignore already closed server
      }
    }
    if (this.#pendingLogin?.timer) {
      clearTimeout(this.#pendingLogin.timer);
    }
    this.#pendingLogin = null;
  }

  async #request(method, routePath, options = {}) {
    if (!options.allowUnauthenticated && !this.isSignedIn()) {
      throw new Error('Please sign in to MapMyApp on Step 1 first.');
    }
    const headers = {
      accept: options.expectBinary ? 'application/zip, */*' : 'application/json',
    };
    if (this.#cookiePair) {
      headers.cookie = this.#cookiePair;
    }
    if (method !== 'GET' && method !== 'HEAD') {
      headers.origin = this.#origin;
      headers['content-type'] = 'application/json';
      if (this.#csrfToken && !options.allowUnauthenticated) {
        headers['x-mma-csrf'] = this.#csrfToken;
      }
    }
    const res = await fetch(`${this.#baseUrl}${routePath}`, {
      method,
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: AbortSignal.timeout(options.timeoutMs ?? DEFAULT_TIMEOUT_MS),
    });

    const setCookie =
      typeof res.headers.getSetCookie === 'function'
        ? res.headers.getSetCookie()
        : res.headers.get('set-cookie');
    const rotatedCookie = extractCookiePair(setCookie, this.#cookiePair);
    if (rotatedCookie) {
      this.#cookiePair = rotatedCookie;
      this.#notifySessionUpdated();
    }

    if (res.status === 403 && !options.allowUnauthenticated && !options._retriedAfterRefresh) {
      const refreshed = await this.refreshSessionKeepAlive();
      if (refreshed) {
        return this.#request(method, routePath, { ...options, _retriedAfterRefresh: true });
      }
    }

    if (res.status === 401) {
      if (!options.allowUnauthenticated && !options._retriedAfterRefresh) {
        const refreshed = await this.refreshSessionKeepAlive();
        if (refreshed) {
          return this.#request(method, routePath, { ...options, _retriedAfterRefresh: true });
        }
      }
      if (!options.allowUnauthenticated) {
        this.#notifySessionExpired('HTTP_401');
      }
      throw new Error('Your MapMyApp sign-in expired. Click Reconnect to MapMyApp — your local work is safe.');
    }

    if (!res.ok) {
      let friendly = `MapMyApp returned an error (${res.status}). Your local files are safe — please try again.`;
      try {
        const errBody = await res.json();
        const msg = errBody?.error?.message;
        if (typeof msg === 'string' && msg.trim()) friendly = msg.trim();
      } catch {
        // Keep friendly fallback
      }
      throw new Error(friendly);
    }

    if (options.expectBinary) {
      const buf = Buffer.from(await res.arrayBuffer());
      return {
        buffer: buf,
        sha256Header: res.headers.get('x-mma-archive-sha256') || null,
        contentDisposition: res.headers.get('content-disposition') || null,
      };
    }

    const json = res.status === 204 ? {} : await res.json();
    return { json, setCookie };
  }

  /**
   * Truly extends and rotates the 8-hour MapMyApp session cookie via POST /api/session/refresh
   * (serialized with a single-flight lock so concurrent heartbeats never race on cookie rotation).
   * Falls back to GET /api/session first if a CSRF mismatch occurred so rotation succeeds cleanly.
   */
  async refreshSessionKeepAlive({ throwOnNetworkError = false } = {}) {
    if (!this.#cookiePair) return false;
    if (this.#refreshPromise) {
      return await this.#refreshPromise;
    }

    const doRotate = async () => {
      try {
        const sendRefresh = async () =>
          fetch(`${this.#baseUrl}/api/session/refresh`, {
            method: 'POST',
            headers: {
              accept: 'application/json',
              origin: this.#origin,
              'content-type': 'application/json',
              cookie: this.#cookiePair,
              ...(this.#csrfToken ? { 'x-mma-csrf': this.#csrfToken } : {}),
            },
            body: '{}',
            signal: AbortSignal.timeout(12_000),
          });

        let res = await sendRefresh();

        // If CSRF drifted (403), read current valid CSRF via GET /api/session and retry rotation once.
        if (res.status === 403) {
          const probe = await fetch(`${this.#baseUrl}/api/session`, {
            method: 'GET',
            headers: {
              accept: 'application/json',
              cookie: this.#cookiePair,
            },
            signal: AbortSignal.timeout(10_000),
          });
          if (probe.ok) {
            const probeBody = await probe.json().catch(() => ({}));
            if (typeof probeBody?.csrf_token === 'string' && probeBody.csrf_token.trim()) {
              this.#csrfToken = probeBody.csrf_token.trim();
              res = await sendRefresh();
            }
          } else if (probe.status === 401) {
            this.#notifySessionExpired('REFRESH_401');
            return false;
          }
        }

        if (res.status === 401) {
          this.#notifySessionExpired('REFRESH_401');
          return false;
        }
        if (!res.ok) {
          if (throwOnNetworkError && (res.status === 429 || res.status >= 500)) {
            throw new Error(`Transient MapMyApp refresh status (${res.status})`);
          }
          return false;
        }

        const setCookie =
          typeof res.headers.getSetCookie === 'function'
            ? res.headers.getSetCookie()
            : res.headers.get('set-cookie');
        const rotated = extractCookiePair(setCookie, this.#cookiePair);
        if (rotated) this.#cookiePair = rotated;
        const body = await res.json().catch(() => ({}));
        if (body?.authenticated === false) {
          this.#notifySessionExpired('REFRESH_UNAUTHENTICATED');
          return false;
        }
        if (typeof body?.csrf_token === 'string' && body.csrf_token.trim()) {
          this.#csrfToken = body.csrf_token.trim();
        }
        if (body?.account || body?.session?.expires_at) {
          this.#account = {
            displayName: body?.account?.display_name || this.#account?.displayName || 'MapMyApp Founder',
            email: body?.account?.email || this.#account?.email || '',
            expiresAt: body?.session?.expires_at || this.#account?.expiresAt || null,
          };
        }
        const ok = Boolean(this.#cookiePair && this.#csrfToken);
        if (ok) this.#notifySessionUpdated();
        return ok;
      } catch (err) {
        if (throwOnNetworkError) throw err;
        // Transient network hiccup (e.g., PC waking from sleep) — preserve in-memory session!
        return false;
      }
    };

    this.#refreshPromise = doRotate().finally(() => {
      this.#refreshPromise = null;
    });
    return await this.#refreshPromise;
  }

  async startBrowserPkceLogin() {
    this.cancelPendingLogin();
    const codeVerifier = crypto.randomBytes(32).toString('base64url');
    const codeChallenge = crypto
      .createHash('sha256')
      .update(codeVerifier, 'ascii')
      .digest('base64url');
    const expectedState = crypto.randomBytes(16).toString('base64url');

    let resolveDone;
    let rejectDone;
    const completionPromise = new Promise((resolve, reject) => {
      resolveDone = resolve;
      rejectDone = reject;
    });

    const server = http.createServer(async (req, res) => {
      try {
        const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
        if (reqUrl.pathname !== '/callback') {
          res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
          res.end('Not found');
          return;
        }
        const code = reqUrl.searchParams.get('code') || '';
        const state = reqUrl.searchParams.get('state') || '';
        if (!code || state !== expectedState) {
          res.writeHead(400, { 'content-type': 'text/html; charset=utf-8' });
          res.end('<h1>Sign-in check did not match</h1><p>Please return to Antigravity and try Sign In again.</p>');
          return;
        }

        const addr = server.address();
        const port = typeof addr === 'object' && addr ? addr.port : 0;
        const redirectUri = `http://127.0.0.1:${port}/callback`;

        const exchanged = await this.#request('POST', '/api/session/plugin-exchange', {
          allowUnauthenticated: true,
          body: { code, code_verifier: codeVerifier, redirect_uri: redirectUri },
        });
        const cookiePair = extractCookiePair(exchanged.setCookie);
        const csrfToken = exchanged.json?.csrf_token;
        if (!cookiePair || typeof csrfToken !== 'string' || !csrfToken) {
          throw new Error('Could not complete secure MapMyApp session exchange.');
        }

        this.#cookiePair = cookiePair;
        this.#csrfToken = csrfToken;
        this.#account = {
          displayName: exchanged.json?.account?.display_name || 'MapMyApp Founder',
          email: exchanged.json?.account?.email || '',
          expiresAt: exchanged.json?.session?.expires_at || null,
        };
        this.#notifySessionUpdated();

        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Connected to Google Antigravity</title></head>
<body style="font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;">
  <div style="max-width:420px;background:#fff;border:1px solid #cbd5e1;border-radius:16px;padding:28px;text-align:center;box-shadow:0 8px 24px rgba(15,23,42,.08);">
    <div style="font-size:36px;margin-bottom:8px;">✓</div>
    <h1 style="margin:0 0 10px;font-size:20px;color:#166534;">Connected to Google Antigravity!</h1>
    <p style="margin:0;color:#475569;font-size:14px;line-height:1.5;">Signed in as <strong>${escapeHtml(this.#account.displayName)}</strong>. You can close this browser tab and jump right back to MapMyApp Studio inside Antigravity.</p>
  </div>
</body></html>`);

        this.cancelPendingLogin();
        resolveDone(this.#account);
      } catch (err) {
        res.writeHead(500, { 'content-type': 'text/html; charset=utf-8' });
        res.end('<h1>Connection paused</h1><p>Please return to Antigravity and click Sign In again.</p>');
        this.cancelPendingLogin();
        rejectDone(err);
      }
    });

    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });

    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const authorizeUrl = `${this.#baseUrl}/?plugin_connect=1&port=${port}&state=${encodeURIComponent(expectedState)}&code_challenge=${encodeURIComponent(codeChallenge)}`;

    const timer = setTimeout(() => {
      this.cancelPendingLogin();
      rejectDone(new Error('Sign-in timed out before approval. Click Sign In with MapMyApp to try again.'));
    }, 180_000);

    this.#pendingLogin = {
      server,
      timer,
      authorizeUrl,
      port,
      completionPromise,
    };

    // Prevent unhandled rejection if caller checks later
    completionPromise.catch(() => {});

    return { authorizeUrl, port };
  }

  async waitForPendingLogin(waitMs = 120_000) {
    if (this.isSignedIn()) return this.getAccount();
    if (!this.#pendingLogin) {
      throw new Error('Click Sign In with MapMyApp first.');
    }
    let timer = null;
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(
        () => reject(new Error('Still waiting for browser sign-in. Click Connect in your browser, then click Refresh.')),
        waitMs,
      );
    });
    try {
      return await Promise.race([this.#pendingLogin.completionPromise, timeoutPromise]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async listProjects({ force = false } = {}) {
    const now = Date.now();
    if (!force && this.#lastProjectsCache.items.length > 0 && now - this.#lastProjectsCache.atMs < 30_000) {
      return this.#lastProjectsCache.items;
    }
    if (this.#listProjectsPromise) {
      return await this.#listProjectsPromise;
    }

    const run = async () => {
      const { json } = await this.#request('GET', '/api/projects', { timeoutMs: 12_000 });
      const raw = Array.isArray(json?.projects) ? json.projects : [];
      const results = new Array(raw.length);
      let nextIndex = 0;
      // Keep max concurrent probes <= 2 (sequential guided -> doc-import fallback per worker)
      // so we stay safely under AWS Lambda starter concurrency limits!
      const concurrency = Math.min(2, Math.max(1, raw.length));

      const worker = async () => {
        while (nextIndex < raw.length) {
          const current = nextIndex;
          nextIndex += 1;
          const p = raw[current];
          const id = String(p?.project_id || p?.id || '');
          if (!id) continue;
          const packetProjectId =
            typeof p.source_blueprint_project_id === 'string' && p.source_blueprint_project_id.trim()
              ? p.source_blueprint_project_id.trim()
              : id;
          let latestPacketId = null;
          let hasBuildPack = false;

          try {
            const guidedRes = await this.#request(
              'GET',
              `/api/projects/${encodeURIComponent(packetProjectId)}/governed-packets/latest/review`,
              { timeoutMs: 10_000 },
            );
            const pid =
              guidedRes.json?.review?.packet_id ||
              guidedRes.json?.review?.packet?.packet_id ||
              null;
            if (typeof pid === 'string' && pid.trim()) {
              latestPacketId = pid.trim();
              hasBuildPack = true;
            }
          } catch {
            // Not a Guided Interview Build Pack — check Import PRD / Docs below
          }

          if (!latestPacketId) {
            try {
              const docRes = await this.#request(
                'GET',
                `/api/projects/${encodeURIComponent(id)}/doc-import`,
                { timeoutMs: 10_000 },
              );
              if (docRes.json?.blueprint?.status === 'APPROVED') {
                const cleanId = id.replaceAll('-', '').slice(0, 16).toUpperCase();
                latestPacketId = `DOC-PKT-${cleanId}`;
                hasBuildPack = true;
              }
            } catch {
              // Project does not have an approved Import PRD / Docs Blueprint yet
            }
          }

          results[current] = {
            projectId: id,
            packetProjectId,
            name: String(p.name || p.project_name || 'Untitled Project'),
            status: String(p.lifecycle_state || p.status || 'ACTIVE'),
            hasBuildPack,
            latestPacketId,
          };
        }
      };

      await Promise.all(Array.from({ length: concurrency }, () => worker()));
      const filtered = results.filter(Boolean);
      this.#lastProjectsCache = { atMs: Date.now(), items: filtered };
      return filtered;
    };

    this.#listProjectsPromise = run().finally(() => {
      this.#listProjectsPromise = null;
    });
    return await this.#listProjectsPromise;
  }

  async downloadAntigravityBuildPack(projectId, packetId) {
    const isDocImportPack = String(packetId || '').toUpperCase().startsWith('DOC-PKT-');
    const routePath = isDocImportPack
      ? `/api/projects/${encodeURIComponent(projectId)}/doc-import/build-pack.zip?builder=antigravity`
      : `/api/projects/${encodeURIComponent(projectId)}/governed-packets/${encodeURIComponent(packetId)}/slice-delivery/antigravity-download`;
    const res = await this.#request('GET', routePath, {
      expectBinary: true,
      timeoutMs: 30_000,
    });
    if (!res.buffer || res.buffer.length === 0) {
      throw new Error('Downloaded Build Pack was empty.');
    }
    if (res.buffer.length > 52_428_800) {
      throw new Error('Downloaded Build Pack exceeded the 50 MB safety cap.');
    }
    const actualSha = crypto.createHash('sha256').update(res.buffer).digest('hex');
    if (res.sha256Header && res.sha256Header.toLowerCase() !== actualSha.toLowerCase()) {
      throw new Error('Build Pack safety seal (SHA-256) did not match. Download stopped safely.');
    }
    return { buffer: res.buffer, sha256: actualSha };
  }

  async getAuditBuildView(projectId) {
    const { json } = await this.#request(
      'GET',
      `/api/projects/${encodeURIComponent(projectId)}/audit-build/builder/antigravity`,
    );
    return json?.audit ?? null;
  }

  async sendBridgeHeartbeat(payload) {
    const { json } = await this.#request('POST', '/api/antigravity-bridge/heartbeat', {
      body: payload || {},
      timeoutMs: 12_000,
    });
    return {
      connection: json?.connection ?? null,
      pendingJob: json?.pending_job ?? null,
    };
  }

  async updateBridgeJob(jobId, payload) {
    const { json } = await this.#request(
      'POST',
      `/api/antigravity-bridge/jobs/${encodeURIComponent(jobId)}/update`,
      {
        body: payload || {},
        timeoutMs: 12_000,
      },
    );
    return json?.job ?? null;
  }

  async startAuditBuild(projectId) {
    const { json } = await this.#request(
      'POST',
      `/api/projects/${encodeURIComponent(projectId)}/audit-build/start`,
      { body: { target_builder: 'antigravity' } },
    );
    return json?.audit ?? null;
  }

  async submitAuditGaps(projectId, gapsText, noGapsReported) {
    const { json } = await this.#request(
      'POST',
      `/api/projects/${encodeURIComponent(projectId)}/audit-build/gaps`,
      {
        body: {
          gaps_text: gapsText || '',
          no_gaps_reported: Boolean(noGapsReported),
          target_builder: 'antigravity',
          operation_id: `plugin-gaps-${crypto.randomUUID()}`,
        },
      },
    );
    return json?.audit ?? null;
  }

  async submitAuditReceipt(projectId, receiptText) {
    const { json } = await this.#request(
      'POST',
      `/api/projects/${encodeURIComponent(projectId)}/audit-build/receipt`,
      {
        body: {
          receipt_text: receiptText,
          target_builder: 'antigravity',
          operation_id: `plugin-rcpt-${crypto.randomUUID()}`,
        },
        timeoutMs: 60_000,
      },
    );
    return json?.audit ?? null;
  }

  async submitUiTapCheck(projectId, confirmed, issueNote) {
    const { json } = await this.#request(
      'POST',
      `/api/projects/${encodeURIComponent(projectId)}/audit-build/tap-check`,
      {
        body: {
          confirmed: Boolean(confirmed),
          ...(issueNote ? { issue_note: issueNote } : {}),
          target_builder: 'antigravity',
          operation_id: `plugin-tap-${crypto.randomUUID()}`,
        },
      },
    );
    return json?.audit ?? null;
  }

  async resolveOwnerDecision(projectId, ruleText, resolvesPromptId) {
    const { json } = await this.#request(
      'POST',
      `/api/projects/${encodeURIComponent(projectId)}/audit-build/standing-decisions`,
      {
        body: {
          text: ruleText,
          ...(resolvesPromptId ? { resolves_prompt_id: resolvesPromptId } : {}),
          target_builder: 'antigravity',
        },
      },
    );
    return json?.audit ?? null;
  }

  async submitFixMyBuild(projectId, problemDescription) {
    const { json } = await this.#request(
      'POST',
      `/api/projects/${encodeURIComponent(projectId)}/audit-build/fix`,
      {
        body: {
          problem_description: problemDescription,
          target_builder: 'antigravity',
          operation_id: `plugin-fix-${crypto.randomUUID()}`,
        },
        timeoutMs: 60_000,
      },
    );
    return json?.audit ?? null;
  }

  async downloadFixAttachmentBytes(projectId, fixRequestId, attachmentId) {
    if (!this.#cookiePair) return null;
    const url = `${this.#baseUrl}/api/projects/${encodeURIComponent(projectId)}/audit-build/fix/${encodeURIComponent(fixRequestId)}/attachments/${encodeURIComponent(attachmentId)}`;
    const res = await fetch(url, {
      method: 'GET',
      headers: {
        cookie: this.#cookiePair,
      },
      signal: AbortSignal.timeout(20_000),
    });
    if (!res.ok) return null;
    const arrayBuf = await res.arrayBuffer();
    return Buffer.from(arrayBuf);
  }

  async completeAuditBuild(projectId, confirmationNote) {
    const { json } = await this.#request(
      'POST',
      `/api/projects/${encodeURIComponent(projectId)}/audit-build/complete`,
      {
        body: {
          confirmation_note: confirmationNote || 'Approved by founder inside MapMyApp Studio.',
          target_builder: 'antigravity',
        },
      },
    );
    return json?.audit ?? null;
  }

  async createBlueprintAddendum(projectId, payload) {
    const { json } = await this.#request(
      'POST',
      `/api/projects/${encodeURIComponent(projectId)}/blueprint-addenda`,
      {
        body: {
          title: payload?.title || '',
          summary_plain_english: payload?.summary_plain_english || '',
          ...(Array.isArray(payload?.changes) && payload.changes.length > 0
            ? { changes: payload.changes }
            : {}),
          ...(Array.isArray(payload?.untouched) && payload.untouched.length > 0
            ? { untouched: payload.untouched }
            : {}),
          ...(Array.isArray(payload?.affected_areas) && payload.affected_areas.length > 0
            ? { affected_areas: payload.affected_areas }
            : {}),
          source_builder: 'antigravity',
        },
      },
    );
    return json ?? null;
  }

  async createPersonalMcpToken(label = 'Antigravity Desktop (1-Click)', builder = 'antigravity') {
    const { json } = await this.#request('POST', '/api/mcp-admin/personal-tokens', {
      body: {
        builder: String(builder || 'antigravity'),
        label: String(label || 'Antigravity Desktop (1-Click)').slice(0, 60),
      },
    });
    if (!json || typeof json.access_token !== 'string' || !json.access_token.startsWith('mma_pat_')) {
      throw new Error('MapMyApp did not return a Cloud MCP token. Please try again.');
    }
    return json;
  }

  async signOut() {
    if (this.isSignedIn()) {
      try {
        await this.#request('POST', '/api/session/logout', { body: {} });
      } catch {
        // Ignore network errors on sign-out
      }
    }
    this.clearMemorySession();
  }
}
