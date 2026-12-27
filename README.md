# Lorikeet Security - Burp Suite Extension

Burp Suite Professional extension for the Lorikeet Security PTaaS platform. Pull findings into Burp, report new findings back with a right-click, check testing scope, request retests, and search the vulnerability knowledge base -- all without leaving Burp Suite.

This extension talks to the Lorikeet Security MCP server (`/ptaas/mcp/`) -- the same JSON-RPC tool surface available to AI agents like Claude Code and Cursor. There is no separate REST API.

## Features

- **Sync Findings** -- Pull PTaaS pentest findings into a Burp tab with severity colour coding, sortable columns, a search/severity/status filter bar, and a detail pane. Selecting a finding lazily loads its full description, attack scenario, evidence, and remediation.
- **Passive Correlation** -- Read-only `HttpHandler` that inspects in-scope HTTP responses (with zero extra requests) for high-signal issues (CORS wildcard with credentials, exposed `.git/HEAD`, SQL/stack trace error disclosures, missing HSTS on HTTPS) and reports deduplicated `AuditIssue` entries to Burp's SiteMap and Findings tab.
- **Request Retest** -- Request a pentester retest directly from the Findings tab (`retest.request`).
- **Import to SiteMap** -- Push any synced Lorikeet finding into Burp's SiteMap as a native `AuditIssue`.
- **Export SARIF / JSON** -- Export visible findings to SARIF 2.1.0 or JSON.
- **Push Findings** -- Right-click any request in Proxy, Repeater, Target, or Intruder to report a finding to the Lorikeet Security platform with a structured form (title, severity, CWE, description, evidence). The server scope-checks the affected asset and rejects out-of-scope targets. Findings land as `pending_review` until a human Lorikeet pentester approves them.
- **Check Scope** -- Right-click a request to verify whether its host is within your authorised testing scope before you touch it.
- **Search Knowledge Base** -- Right-click a request to search the OWASP ASVS/WSTG/Top10 + MITRE CWE/CAPEC knowledge base.
- **Send to Repeater** -- Open a finding's affected asset directly in Burp Repeater for manual testing.
- **Persistent Settings** -- API URL and MCP token are saved across Burp sessions.

> This extension does not launch ASM scans and does not run its own AI analysis of traffic -- the Lorikeet MCP server intentionally exposes only the curated PTaaS findings surface, not the ASM scanner or arbitrary request analysis. Everything shown here reflects real data from your Lorikeet Security account.

## Requirements

- Burp Suite Professional 2023.1 or later (Montoya API)
- Java 17+
- A Lorikeet Security platform account with an MCP API token

## Installation

1. Build the extension JAR (see below), or obtain a pre-built JAR.
2. In Burp Suite, go to **Extensions > Installed > Add**.
3. Set Extension type to **Java**.
4. Select the built JAR file.
5. The "Lorikeet Security" tab will appear in the Burp tab bar.

## Configuration

1. Open the **Lorikeet Security** tab in Burp.
2. Switch to the **Settings** sub-tab.
3. Enter your Lorikeet Security platform URL (default: `https://lorikeetsecurity.com`). The MCP endpoint is derived as `{url}/ptaas/mcp/`.
4. Enter your MCP API key (starts with `lkmcp_`, generated in the PTaaS portal under Settings > MCP Tokens).
5. Click **Test Connection** to verify.
6. Click **Save Settings**.

## Usage

### Viewing Findings

1. Open the **Lorikeet Security** tab.
2. On the **Findings** sub-tab, click **Sync Findings**.
3. Findings appear in the table with severity colour coding.
4. Click a row to load and see full details (description, attack scenario, evidence, remediation) in the pane below.
5. Select a finding and click **Send to Repeater** to open the affected URL in Repeater.

### Reporting a Finding from Burp

1. In Proxy, Repeater, Target, or Intruder, right-click a request.
2. Select **Report Finding to Lorikeet**.
3. Fill in the title, severity, CWE, and description.
4. The raw request and response are automatically attached as evidence.
5. Click OK to push the finding to the platform. The affected asset must be in scope, or the server will reject it.

### Checking Scope

1. Right-click a request.
2. Select **Check Lorikeet Scope**.
3. A dialog shows whether the request's host is in scope, out of scope, or unknown, and how many scope rules matched.

### Searching the Knowledge Base

1. Right-click a request.
2. Select **Search Lorikeet Knowledge Base**.
3. Enter a query (e.g. "reflected XSS", "JWT algorithm confusion").
4. Matching entries are shown with severity, source, and a description snippet.

## Building from Source

### Maven

```bash
mvn clean package
```

The JAR is produced at `target/lorikeet-burp-extension-1.0.0.jar`.

### Gradle

```bash
gradle clean build
```

The JAR is produced at `build/libs/lorikeet-burp-extension-1.0.0.jar`.

## Project Structure

```
src/main/java/com/lorikeet/burp/
  LorikeetExtension.java          - Main entry point (BurpExtension)
  LorikeetAPI.java                - JSON-RPC client for the Lorikeet Security MCP server
  JsonCodec.java                  - Dependency-free JSON parser and serializer
  SarifExporter.java              - SARIF 2.1.0 and JSON exporter
  PassiveCorrelationHandler.java  - Read-only passive HTTP response correlation
  ContextMenuHandler.java         - Right-click context menu integration
  ui/
    LorikeetTab.java              - Main extension tab
    SettingsPanel.java            - API connection settings
    FindingsPanel.java            - Filterable findings table, actions, and detail view
```

## Troubleshooting

- **Connection failed**: Verify the platform URL is reachable and the MCP API key is correct and unrevoked. Check the Burp Extensions > Output tab for detailed error messages.
- **"Missing required scope" errors**: Your token doesn't carry the scope a given action needs. Ask your account admin to reissue a token with the needed scopes.
- **No findings appearing**: Ensure your MCP token has the `findings:read` scope. Click Sync Findings to refresh.
- **Extension not loading**: Confirm you are running Burp Suite 2023.1+ with Java 17+. Check the Errors tab in Extensions for stack traces.

## License

MIT License -- see [LICENSE](LICENSE) for details.
