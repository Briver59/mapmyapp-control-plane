---
name: mapmyapp-control-plane
description: Connects Google Antigravity to MapMyApp.ai's Autopilot Control Plane so non-coders can build verified Blueprints hands-free, watch live localhost previews, and run automated Audit my Build! inspections.
---

# MapMyApp Control Plane

Use the `open_control_plane` tool whenever the founder wants to connect Google Antigravity to MapMyApp.ai, switch between local apps, run Launch Doctor, or view live build status in the side pane.

## Autopilot Build Loop Tools (For Dedicated App Build Sessions)

When running an authorized MapMyApp Autopilot build inside a project's isolated folder (`Documents/MapMyApp_Apps/<app-name>`):
1. Call `autopilot_status` to read the active authorized slice, standing rules, and exact MapMyApp prompt.
2. On **Slice 000**, inspect the folder read-only, plan the live `localhost` preview server + mobile-ready PWA basics, call `autopilot_submit_gaps`, and wait for the founder's approval via `autopilot_wait_owner`.
3. On **Slice 001..N**, build ONLY the single active slice, keep the live `localhost` preview running and report its URL with `autopilot_report_preview`, run local tests, commit one clean local save-game on the feature branch, and send the proof receipt via `autopilot_submit_receipt`.
4. Follow `nextAction` automatically (`NEXT_SLICE` → build next slice; `CORRECTIVE_FIX` → fix & re-submit; `WAIT_FOR_SCREEN_CHECK` or `WAIT_FOR_3_OF_3_APPROVAL` → call `autopilot_wait_owner`; `READY_FOR_SIGN_OFF` / `COMPLETED` / `PAUSED` → stop cleanly and summarize in plain 5th-grade English).
5. **Living Blueprint Sync (Blueprint-Originated Apps Only):** Do NOT interrupt normal Blueprint slices with this prompt. Whenever the founder later asks you directly in chat to tweak or change behavior outside a MapMyApp Fix Work Order, finish and verify their tweak, then present a clear **YES / NO** confirmation: *"Would you like to save this change to your MapMyApp.ai Blueprint?"* ONLY if they choose **YES**, call `autopilot_save_blueprint_update` with a plain-English title and summary (zero secrets). Never save silently, and never offer this on Rescue / non-Blueprint apps.
