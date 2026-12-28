# MapMyApp Control Plane for Google Antigravity

**From messy idea to verified, build-ready app — calmly, one slice at a time.**

The **MapMyApp Control Plane** plugin connects [MapMyApp.ai](https://mapmyapp.ai) directly to Google Antigravity so non-technical founders (and fast-moving builders) can turn an approved MapMyApp Digital Blueprint into a tested, secure, 100%-owned web app — without memorizing terminal commands, copy-pasting giant prompts, or getting stuck in break-fix loops.

---

## What This Plugin Does

- **Hands-Free Slice-by-Slice Autopilot:** Loads your approved MapMyApp Blueprint into a clean, isolated local folder (`Documents/MapMyApp_Apps/<your-app>`) and builds one verified slice at a time while MapMyApp's cloud **`Audit my Build!`** inspector checks every receipt before unlocking the next slice.
- **1-of-N Active App Switcher:** Manage multiple Antigravity apps cleanly from a single side-pane picker — switching apps updates your preview, Launch Keys Vault, and Launch Doctor automatically.
- **One-Click Local Preview:** Wake up, open, or stop your live local app preview right from the side pane so you can tap through real screens as they're built.
- **Launch Doctor & Collapsible Pre-Flight Checks:** Run a plain-English health check anytime (connection status, preview health, secret scan, Cloud Run readiness, and 1-click Undo to any earlier working Git Save-Game).
- **Private Local Launch Keys Vault:** Keep database URLs and API keys strictly in local temporary memory on your computer — never written into project code and never uploaded to MapMyApp's servers.
- **1-Click Cloud MCP Auto-Connect:** Automatically configures and verifies `mapmyapp-cloud` (`https://beta.mapmyapp.ai/api/mcp`) inside Antigravity without touching your other MCP servers — zero manual JSON editing or token pasting.
- **PRD & Doc-Import Build Packs:** Supports both Guided Interview Blueprints and imported PRD/Doc Build Packs (`DOC-PKT-*`), automatically linking apps you already built locally.
- **1-Click Google Cloud Home & Launch Prep:** Automatically creates a dedicated 1-to-1 Google Cloud project for each app, retries live URL reporting with multi-region fallback, and guides you calmly through launching on Google Cloud Run.

---

## Quick Start (30 Seconds)

1. **Install the plugin** in Google Antigravity (**Customizations → Marketplace → MapMyApp Control Plane → Add**).
2. **Open the side pane:** In any Antigravity chat, click **`+ → MapMyApp`** (or ask *"Open MapMyApp Control Plane in the side pane"*).
3. **Connect once:** Click **Connect to MapMyApp →** to sign in securely via OAuth 2.0 PKCE (tokens stay in local memory only).
4. **Click Send to Antigravity on MapMyApp.ai:** Your Blueprint slices build sequentially with automated tests, clean local Git Save-Games, and timestamped audit proof.

---

## Proven in Real-World Builds

See a complete, unedited 30-slice build walkthrough (368 requirements, 56/56 passing automated tests, 0 security gaps, built in 1h 52m on a standard laptop):  
👉 **[MapMyApp.ai + Google Antigravity Case Study](https://mapmyapp.ai/case-study/antigravity)**

---

## Privacy & Founder Safety Guarantees

- **Zero Secrets on Disk or in Chat:** OAuth sign-in tokens and Launch Keys stay strictly in local memory (`RAM`) and are cleared automatically when you close or sign out.
- **Guarded External Actions:** Never force-pushes, never pushes directly to `main` or `dev`, and never deploys to Google Cloud without your explicit approval.
- **100% Code Ownership:** Every line of code, test, and Git commit stays in your own isolated local workspace folder.

---

## Release Highlights (v1.0.3)

- **Cross-Node Compatibility (`bin/launcher.mjs`):** Runs cleanly on Node.js 20, 22, 24, and 25+ by gating `--use-system-ca` to Node `>= 22.15.0` and removing unused `node:sqlite` startup imports.
- **1-Click Cloud MCP Auto-Connect:** Safely merges and verifies `mapmyapp-cloud` in `~/.gemini/config/mcp_config.json` without disturbing existing MCP servers, backed by a 1-click **Auto-Connect Cloud MCP** button and status pill.
- **DOC-PKT & Local Workspace Linking:** Adds full `DOC-PKT-*` Build Pack download/import support and auto-links already-built local project folders.
- **Hardened Cloud Run Launch & Sync:** Adds 3× live URL update retries, all-region Cloud Run fallback, Windows-safe env var quoting, serialized OS session vault writes, and capped 2-worker request throttling to eliminate API spikes.
- **Security & Privacy:** All tokens remain scoped strictly in local memory or OS-encrypted vault storage with zero hardcoded credentials.

---

## Requirements & Support

- **Requirements:** Google Antigravity + Node.js (`>= 20.0.0`; automatically enables `--use-system-ca` on Node `>= 22.15.0` via `bin/launcher.mjs`) + a [MapMyApp.ai](https://mapmyapp.ai) account. *(Optional: `git` for local Save-Games and `gcloud` CLI for Google Cloud Run launch.)*
- **Support:** [support@mapmyapp.ai](mailto:support@mapmyapp.ai) · [https://mapmyapp.ai](https://mapmyapp.ai)
