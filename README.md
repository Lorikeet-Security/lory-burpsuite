<p align="center">
  <img src="https://lorikeetsecurity.com/talon/assets/images/lory/lory-avatar.png?v=4" width="120" alt="Lory">
</p>

<h1 align="center">Lory for Burp Suite</h1>

<p align="center">
  <strong>Lorikeet Security inside Burp Suite Pro: sync findings, correlate live traffic, verify scope, request retests, and export SARIF.</strong>
</p>

<p align="center">
  <a href="https://github.com/Lorikeet-Security/lory-burpsuite/releases"><img src="https://img.shields.io/badge/Release-v1.3.0-ba5663?style=for-the-badge" alt="Release v1.3.0"></a>
  <img src="https://img.shields.io/badge/Java-17+-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white" alt="Java 17+">
  <img src="https://img.shields.io/badge/Burp_Montoya-2025.2-FF6633?style=for-the-badge" alt="Montoya 2025.2">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-20c997?style=for-the-badge" alt="MIT License"></a>
</p>

> [!WARNING]
> **Authorized Testing Only.** Only use against targets within your authorized engagement scope.

---

## Quickstart

### 1. Install the Extension

Download `lorikeet-burp-extension-1.3.0.jar` from [Releases](https://github.com/Lorikeet-Security/lory-burpsuite/releases) (or build from source below), then in Burp Suite:

1. Open **Extensions > Installed > Add**.
2. Set Extension type to **Java** and select `lorikeet-burp-extension-1.3.0.jar`.
3. Open the new **Lorikeet Security** tab.

### 2. Connect Your Account

1. Go to **Lorikeet Security > Settings**.
2. Keep the default platform URL (`https://lorikeetsecurity.com`) or enter your self-hosted HTTPS URL.
3. Paste your `lkmcp_...` API token from your Lorikeet Security dashboard.
4. Click **Test Connection** (saves automatically on success) or **Save Settings**.

---

## Features

| Capability | Description |
| :--- | :--- |
| **Pull Burp Issues & Push to Talon** | Import Burp Scanner/SiteMap `AuditIssue` items with **Pull Burp Issues** and push single or multi-selected findings to an engagement with **Push to Talon** (remembers your Engagement ID). |
| **Pull Talon & View Assets** | Sync remote findings by store (`All Stores`, `Lory Engagements`, `Pentest`) with **Pull Talon** without wiping local Burp/AI/passive rows, and inspect scoped targets with **View Assets**. |
| **Lory AI Scanning** | Run **Scan Proxy Traffic** on up to 10 recent in-scope proxy endpoints or right-click any request for **Scan with Lory AI**. |
| **Passive Traffic Correlation** | Zero-overhead, read-only `HttpHandler` that inspects in-scope responses for CORS `*` + credentials, missing HSTS, exposed `.git/HEAD`, and SQL/stack-trace errors, logging deduplicated `AuditIssue` items. |
| **SiteMap Integration** | Import one or more selected findings directly into Burp's native **Target > SiteMap** as `AuditIssue` entries. |
| **Request Retest** | Trigger a pentester retest directly from the **Findings** tab. |
| **Send to Repeater** | Open any finding's affected URL in Burp Repeater with one click (IPv4, IPv6, and custom port safe). |
| **Scope Verification** | Right-click any request in Proxy, Repeater, Target, or Intruder to verify whether its host is in your authorized scope. |
| **Knowledge Base Search** | Right-click any request to query OWASP ASVS/WSTG/Top 10 and MITRE CWE/CAPEC guidance pre-filled from the request path. |
| **SARIF 2.1.0 & JSON Export** | Export filtered findings to SARIF v2.1.0 or JSON for CI/CD and reporting. |

---

## Usage

### Findings Tab
1. **Primary Actions (Row 1):** Click **Pull Burp Issues** to import Burp Scanner issues, select one or more rows and click **Push to Talon** to submit them to an engagement, click **Scan Proxy Traffic** to analyze recent in-scope proxy traffic with Lory AI, or click **Export SARIF / JSON**.
2. **Talon Sync & Filters (Row 2):** Choose a store (`All Stores`, `Lory Engagements`, `Pentest`) and click **Pull Talon** to merge remote findings with local rows, click **View Assets** to inspect scoped assets, or filter by text, severity, and status.
3. **Detail & Triage:** Select a row to inspect full details, then use **Push to Talon**, **Send to Repeater**, **Request Retest**, or **Import to SiteMap**.

### Right-Click Context Menu
Right-click any HTTP request in **Proxy**, **Repeater**, **Target**, or **Intruder**:
- **Check Lorikeet Scope** to confirm authorization before testing.
- **Push to Talon** to submit a finding directly from the selected request/response (with editable Affected Asset and saved Engagement ID).
- **Scan with Lory AI** to analyze the selected request/response and log discovered issues to the Findings table and SiteMap.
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
mvn clean verify          # runs JUnit 5 tests + packages target/lorikeet-burp-extension-1.3.0.jar

# Gradle
gradle clean check build  # runs JUnit 5 tests + packages build/libs/lorikeet-burp-extension-1.3.0.jar
```

### Project Structure
```
src/
├── main/java/com/lorikeet/burp/
│   ├── LorikeetExtension.java          Entry point (BurpExtension)
│   ├── LorikeetAPI.java                JSON-RPC client & URL/TLS validation
│   ├── JsonCodec.java                  Zero-dependency RFC-8259 JSON parser/serializer
│   ├── SarifExporter.java              SARIF v2.1.0 & JSON exporter
│   ├── PassiveCorrelationHandler.java  Read-only in-scope HTTP response listener
│   ├── ContextMenuHandler.java         Right-click context menu provider
│   └── ui/
│       ├── LorikeetTab.java            Main suite tab
│       ├── SettingsPanel.java          Connection settings & test-before-save
│       └── FindingsPanel.java          Filterable table, SiteMap import, retest & export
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
