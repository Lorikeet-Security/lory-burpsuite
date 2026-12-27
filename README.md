<p align="center">
  <img src="https://lorikeetsecurity.com/talon/assets/images/lory/lory-avatar.png?v=4" width="120" alt="Lory">
</p>

<h1 align="center">Lory</h1>

<p align="center">
  <strong>Lorikeet Security inside Burp Suite Pro: sync project-scoped Talon findings, scan traffic with Lory AI, correlate live responses, request retests, and export SARIF.</strong>
</p>

<p align="center">
  <a href="https://github.com/Lorikeet-Security/lory-burpsuite/releases"><img src="https://img.shields.io/badge/Release-v1.3.6-ba5663?style=for-the-badge" alt="Release v1.3.6"></a>
  <img src="https://img.shields.io/badge/Java-17+-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white" alt="Java 17+">
  <img src="https://img.shields.io/badge/Burp_Montoya-2025.2-FF6633?style=for-the-badge" alt="Montoya 2025.2">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-20c997?style=for-the-badge" alt="MIT License"></a>
</p>

> [!WARNING]
> **Authorized Testing Only.** Only use against targets within your authorized engagement scope.

---

## Quickstart

### 1. Install the Extension

Download `lorikeet-burp-extension-1.3.6.jar` from [GitHub Releases](https://github.com/Lorikeet-Security/lory-burpsuite/releases) (or build from source below), then in Burp Suite:

1. Open **Extensions > Installed > Add**.
2. Set Extension type to **Java** and select `lorikeet-burp-extension-1.3.6.jar`.
3. Open the new **Lory** tab.

### 2. Connect Your Account

1. Go to **Lory > Settings**.
2. Keep the default platform URL (`https://lorikeetsecurity.com`) or enter your self-hosted HTTPS URL (`http://localhost` is allowed for local development).
3. Paste your `lkmcp_...` MCP API token from your Lorikeet Security dashboard.
4. Click **Test Connection** (saves automatically on success) or **Save Settings**.

#### MCP Token Scopes

| Scope | Capability |
| :--- | :--- |
| `findings:read` | Pull Talon projects (`projects.list`) and project-scoped findings (`findings.search`), inspect scoped assets, and check target authorization. |
| `findings:write` | Push findings to PTaaS projects (`pentest_findings`) or Lory engagements (`lory_findings`). |
| `kb:read` | Query OWASP ASVS/WSTG/Top 10 and MITRE CWE/CAPEC guidance from the right-click Knowledge Base search. |
| `compliance:read` | Access compliance mapping metadata exposed by Talon. |
| `retest:request` | Request pentester retests directly from the **Findings** tab. |

---

## Core Features

| Capability | Description |
| :--- | :--- |
| **Project-Scoped Talon Sync** | Lists available Talon projects (`projects.list`) and pulls findings (`findings.search`) with `project_id` filtering across stores (`All Stores`, `Lory Engagements`, `Pentest`) without wiping local Burp, AI, or passive rows. |
| **Push to Talon** | Available from the bottom detail action bar (**Push to Talon**), Row 1 toolbar (**Create Finding**), and right-click context menu (**Create Finding in Talon**). Supports both PTaaS projects (`project_id` -> `pentest_findings`) and Lory engagements (`engagement_id` -> `lory_findings`) with pre-populated Title, Severity, Affected Asset, Category, CWE ID, Description, Remediation, and HTTP Evidence. |
| **Pull Burp Issues** | Imports Burp Scanner and SiteMap `AuditIssue` entries, extracting `AuditIssueDefinition` background/remediation/category text, CWE IDs, confidence, and HTTP request/response evidence. |
| **Lory AI Traffic Scanning** | Run **Scan Proxy Traffic** from the toolbar or **Scan with Lory AI** from the context menu. Filters static, binary, and `304` responses, suppresses `low`-confidence noise, maps confidence to Burp `AuditIssueConfidence` (`CERTAIN`, `FIRM`, `TENTATIVE`), and deduplicates `SiteMap` issues. |
| **Passive `ScanCheck` & Correlation** | Registers a Burp `ScanCheck` (`LorikeetScanCheck`) and read-only `HttpHandler` (`PassiveCorrelationHandler`) to inspect in-scope responses for security issues (such as permissive CORS, missing HSTS, exposed `.git/HEAD`, and SQL/stack-trace errors) and log deduplicated `AuditIssue` items. |
| **Request Retest** | Trigger a pentester retest directly from the **Findings** tab detail bar (`retest:request`). |
| **Send to Repeater** | Open any finding's affected URL in Burp Repeater with one click (IPv4, IPv6, and custom port safe). |
| **SARIF 2.1.0 & JSON Export** | Export filtered findings to SARIF v2.1.0 or JSON for CI/CD pipelines and reporting. |
| **Scope & Knowledge Base** | Right-click any request in Proxy, Repeater, Target, or Intruder to verify authorized scope (**Check Lorikeet Scope**) or query OWASP/MITRE guidance (**Search Lorikeet Knowledge Base**). |

---

## Usage

### Findings Tab
1. **Row 1 (Local & AI Actions):** Click **Pull Burp Issues** to import enriched Burp Scanner issues, select rows and click **Create Finding** to push to Talon, click **Scan Proxy Traffic** to analyze recent in-scope proxy traffic with Lory AI, or click **Export SARIF / JSON**.
2. **Row 2 (Talon Sync & Filters):** Choose a store/project and click **Pull Talon** to sync project-scoped findings (`projects.list` + `findings.search` with `project_id` filtering), click **View Assets** to inspect scoped targets, or filter by text, severity, and status.
3. **Detail & Action Bar:** Select a finding to inspect full details and use **Push to Talon**, **Send to Repeater**, **Request Retest**, or **Import to SiteMap**.

### Right-Click Context Menu
Right-click any HTTP request in **Proxy**, **Repeater**, **Target**, or **Intruder**:
- **Check Lorikeet Scope** to confirm authorization before testing.
- **Create Finding in Talon** to open the pre-populated Push to Talon dialog for PTaaS projects (`project_id`) or Lory engagements (`engagement_id`).
- **Scan with Lory AI** to analyze the selected request/response and log deduplicated issues to the Findings table and SiteMap.
- **Search Lorikeet Knowledge Base** to pull remediation and test cases for the active endpoint.

---

<details>
<summary><strong>Build from Source, Project Structure &amp; Troubleshooting</strong></summary>

### Requirements
- Burp Suite Professional 2023.1+ (Montoya API)
- Java 17+

### Build & Test
```bash
# Maven
mvn clean verify          # runs JUnit 5 tests + packages target/lorikeet-burp-extension-1.3.6.jar

# Gradle
gradle clean check build  # runs JUnit 5 tests + packages build/libs/lorikeet-burp-extension-1.3.6.jar
```

### Project Structure
```
src/
├── main/java/com/lorikeet/burp/
│   ├── LorikeetExtension.java          Entry point (BurpExtension, registers "Lory" tab)
│   ├── LorikeetAPI.java                JSON-RPC client & URL/TLS validation
│   ├── JsonCodec.java                  Zero-dependency RFC-8259 JSON parser/serializer
│   ├── SarifExporter.java              SARIF v2.1.0 & JSON exporter
│   ├── LorikeetScanCheck.java          Passive/active Burp ScanCheck integration
│   ├── PassiveCorrelationHandler.java  Read-only in-scope HTTP response listener
│   ├── ContextMenuHandler.java         Right-click context menu provider
│   └── ui/
│       ├── LorikeetTab.java            Main suite tab
│       ├── SettingsPanel.java          Connection settings & test-before-save
│       └── FindingsPanel.java          Filterable table, Talon sync, SiteMap import, retest & export
└── test/java/com/lorikeet/burp/
    └── LorikeetBurpTest.java           JUnit 5 unit tests
```

### Troubleshooting
- **Connection failed:** Confirm your platform URL uses `https://` (`http://localhost` is allowed for local dev) and your `lkmcp_...` token is active. Check **Extensions > Output** for details.
- **No findings appearing:** Ensure your token includes `findings:read`, then click **Pull Talon**.
- **Extension fails to load:** Verify Burp Suite 2023.1+ and Java 17+, and check **Extensions > Errors**.

</details>

---

## License

Licensed under the [MIT License](LICENSE).
