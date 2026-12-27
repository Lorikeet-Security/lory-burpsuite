<p align="center">
  <img src="https://lorikeetsecurity.com/talon/assets/images/lory/lory-avatar.png?v=4" width="120" alt="Lory">
</p>

<h1 align="center">Lory for Burp Suite</h1>

<p align="center">
  <strong>Lorikeet Security inside Burp Suite Pro: sync findings, correlate live traffic, verify scope, request retests, and export SARIF.</strong>
</p>

<p align="center">
  <a href="https://github.com/Lorikeet-Security/lory-burpsuite/releases"><img src="https://img.shields.io/badge/Release-v1.0.0-ba5663?style=for-the-badge" alt="Release v1.0.0"></a>
  <img src="https://img.shields.io/badge/Java-17+-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white" alt="Java 17+">
  <img src="https://img.shields.io/badge/Burp_Montoya-2025.2-FF6633?style=for-the-badge" alt="Montoya 2025.2">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-20c997?style=for-the-badge" alt="MIT License"></a>
</p>

> [!WARNING]
> **Authorized Testing Only.** Only use against targets within your authorized engagement scope.

---

## Quickstart

### 1. Install the Extension

Download `lorikeet-burp-extension-1.0.0.jar` from [Releases](https://github.com/Lorikeet-Security/lory-burpsuite/releases) (or build from source below), then in Burp Suite:

1. Open **Extensions > Installed > Add**.
2. Set Extension type to **Java** and select `lorikeet-burp-extension-1.0.0.jar`.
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
| **Findings Sync & Triage** | Pull engagement findings into a sortable, searchable table with severity/status filters and lazy-loaded descriptions, attack scenarios, evidence, and remediation. |
| **Passive Traffic Correlation** | Zero-overhead, read-only `HttpHandler` that inspects in-scope responses for CORS `*` + credentials, missing HSTS, exposed `.git/HEAD`, and SQL/stack-trace errors, logging deduplicated `AuditIssue` items. |
| **SiteMap Integration** | Import synced Lorikeet findings directly into Burp's native **Target > SiteMap** as `AuditIssue` entries. |
| **Request Retest** | Trigger a pentester retest directly from the **Findings** tab. |
| **Send to Repeater** | Open any finding's affected URL in Burp Repeater with one click (IPv4, IPv6, and custom port safe). |
| **Scope Verification** | Right-click any request in Proxy, Repeater, Target, or Intruder to verify whether its host is in your authorized scope. |
| **Knowledge Base Search** | Right-click any request to query OWASP ASVS/WSTG/Top 10 and MITRE CWE/CAPEC guidance pre-filled from the request path. |
| **SARIF 2.1.0 & JSON Export** | Export filtered findings to SARIF v2.1.0 or JSON for CI/CD and reporting. |

---

## Usage

### Findings Tab
1. Click **Sync Findings** to load findings from your Lorikeet Security workspace.
2. Filter by text, severity, or status using the top filter bar.
3. Select a row to inspect full details, then use **Send to Repeater**, **Request Retest**, **Import to SiteMap**, or **Export SARIF / JSON**.

### Right-Click Context Menu
Right-click any HTTP request in **Proxy**, **Repeater**, **Target**, or **Intruder**:
- **Check Lorikeet Scope** to confirm authorization before testing.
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
mvn clean verify          # runs JUnit 5 tests + packages target/lorikeet-burp-extension-1.0.0.jar

# Gradle
gradle clean check build  # runs JUnit 5 tests + packages build/libs/lorikeet-burp-extension-1.0.0.jar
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
- **No findings appearing:** Ensure your token includes `findings:read`, then click **Sync Findings**.
- **Extension fails to load:** Verify Burp Suite 2023.1+ and Java 17+, and check **Extensions > Errors**.

</details>

---

## License

Licensed under the [MIT License](LICENSE).
