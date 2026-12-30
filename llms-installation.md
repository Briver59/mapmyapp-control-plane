# MapMyApp.ai Remote MCP Server — Automated Installation Guide (`llms-installation.md`)

This guide instructs AI coding agents (including **Cline**, **Cursor**, **Claude Code**, **Windsurf**, and **Google Antigravity**) how to connect to the hosted **MapMyApp.ai Cloud MCP Server** using standard **Streamable HTTP MCP** with **OAuth 2.1 PKCE**.

No local build, binary download, or static API key is required.

---

## 1. Server Connection Details

- **Server Name:** `mapmyapp-cloud`
- **Transport:** `streamableHttp` (Remote Streamable HTTP MCP)
- **Endpoint URL:** `https://beta.mapmyapp.ai/api/mcp`
- **Authentication:** OAuth 2.1 with PKCE (browser sign-in prompted automatically on first tool call; tokens stay strictly in memory)
- **Official MCP Registry ID:** `ai.mapmyapp/control-plane` (`v1.0.2`)

---

## 2. Configuration for Cline (`cline_mcp_settings.json`)

Add the following entry inside the `"mcpServers"` object of Cline's MCP settings file:

```json
{
  "mcpServers": {
    "mapmyapp-cloud": {
      "type": "streamableHttp",
      "url": "https://beta.mapmyapp.ai/api/mcp",
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

### Configuration for Standard MCP Clients (Cursor / Claude / Windsurf)

```json
{
  "mcpServers": {
    "mapmyapp-cloud": {
      "url": "https://beta.mapmyapp.ai/api/mcp"
    }
  }
}
```

---

## 3. First-Run Verification Steps

1. Save the MCP configuration above and reload MCP servers in your client.
2. When prompted, complete the **OAuth 2.1 PKCE** browser sign-in with your [MapMyApp.ai](https://mapmyapp.ai) account.
3. Call `mapmyapp_list_projects` to verify the connection and confirm your active MapMyApp Blueprints appear.
4. For any active project, call `mapmyapp_get_blueprint_rules` and `mapmyapp_get_active_slice` to start building one verified slice at a time.

---

## 4. Available MCP Tools

- `mapmyapp_list_projects` — List your authorized MapMyApp projects and Blueprint status.
- `mapmyapp_get_blueprint_rules` — Fetch locked architectural, role, and security/RLS rules before writing code.
- `mapmyapp_get_active_slice` — Retrieve the next authorized build slice or Feature Engine slice.
- `mapmyapp_submit_gaps` — Report pre-flight findings during Slice 000 review.
- `mapmyapp_submit_receipt` — Submit verified build/test proof for independent inspection before unlocking the next slice.
- `mapmyapp_save_blueprint_update` — Record approved As-Built changes back into the living Blueprint.
- `mapmyapp_ingest_fix_slice` — Queue surgical fixes for existing apps.
- `mapmyapp_ingest_rescue_pack` — Load verified Rescue remediation steps.
- `mapmyapp_report_status` — Report clean progress updates to the project owner.

---

## 5. Privacy & Support

- **Zero Secrets Stored in Config:** No static API keys or tokens are stored in `cline_mcp_settings.json`.
- **Homepage:** [https://mapmyapp.ai](https://mapmyapp.ai)
- **Support:** [support@mapmyapp.ai](mailto:support@mapmyapp.ai)
