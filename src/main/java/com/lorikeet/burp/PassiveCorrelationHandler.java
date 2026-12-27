package com.lorikeet.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;

import com.lorikeet.burp.ui.FindingsPanel;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Passive, read-only HTTP response handler that inspects in-scope traffic
 * for high-signal security issues without sending any extra requests.
 *
 * <p>Detected issues are deduplicated per {@code host + path + type} and
 * surfaced in the {@link FindingsPanel}. Native Burp {@code AuditIssue}
 * entries are registered separately by {@link LorikeetScanCheck}.</p>
 */
public class PassiveCorrelationHandler implements HttpHandler {

    private static final int MAX_BODY_INSPECT_CHARS = 262_144;

    private static final Pattern ERROR_PATTERN = Pattern.compile(
            "(You have an error in your SQL syntax"
                    + "|Warning:\\s*pg_\\w+"
                    + "|ORA-\\d{5}"
                    + "|SQLite3::SQLException"
                    + "|Unclosed quotation mark after the character string"
                    + "|Microsoft OLE DB Provider for SQL Server"
                    + "|Traceback \\(most recent call last\\):"
                    + "|Fatal error:.*on line \\d+"
                    + "|java\\.lang\\.[A-Za-z0-9_]+Exception"
                    + "|System\\.[A-Za-z0-9_.]+Exception)",
            Pattern.CASE_INSENSITIVE
    );

    private final MontoyaApi api;
    private final FindingsPanel findingsPanel;
    private final Set<String> reportedKeys = ConcurrentHashMap.newKeySet();
    private final AtomicInteger passiveIdSeq = new AtomicInteger(1);

    /**
     * @param api           Montoya API instance
     * @param findingsPanel findings panel to surface passive detections (may be null)
     */
    public PassiveCorrelationHandler(MontoyaApi api, FindingsPanel findingsPanel) {
        this.api = api;
        this.findingsPanel = findingsPanel;
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
        return RequestToBeSentAction.continueWith(requestToBeSent);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        if (responseReceived.toolSource() == null
                || !responseReceived.toolSource().isFromTool(ToolType.PROXY, ToolType.TARGET, ToolType.REPEATER)) {
            return ResponseReceivedAction.continueWith(responseReceived);
        }

        HttpRequest request = responseReceived.initiatingRequest();
        if (request == null) {
            return ResponseReceivedAction.continueWith(responseReceived);
        }

        String url = request.url();
        if (url == null || !api.scope().isInScope(url)) {
            return ResponseReceivedAction.continueWith(responseReceived);
        }

        String host = extractHost(request, url);
        String path = request.pathWithoutQuery() != null ? request.pathWithoutQuery() : "/";
        HttpRequestResponse reqRes = HttpRequestResponse.httpRequestResponse(request, responseReceived);

        // 1. CORS wildcard with credentials (browsers block credentialed ACAO: * per Fetch spec)
        String acao = responseReceived.headerValue("Access-Control-Allow-Origin");
        String acac = responseReceived.headerValue("Access-Control-Allow-Credentials");
        if ("*".equals(acao != null ? acao.trim() : "")
                && "true".equalsIgnoreCase(acac != null ? acac.trim() : "")) {
            reportIssue(
                    host, path, "CORS_WILDCARD_CREDENTIALS",
                    "CORS Misconfiguration: Wildcard Origin with Credentials",
                    "The response includes both Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true.",
                    "Avoid combining wildcard origins with Access-Control-Allow-Credentials: true. Restrict Access-Control-Allow-Origin to explicit trusted origins.",
                    url,
                    AuditIssueSeverity.LOW,
                    AuditIssueConfidence.FIRM,
                    "CWE-942",
                    reqRes
            );
        }

        // 2. Missing Strict-Transport-Security on HTTPS (deduplicated per host:port)
        if (request.httpService() != null
                && request.httpService().secure()
                && !responseReceived.hasHeader("Strict-Transport-Security")) {
            int port = request.httpService().port();
            reportIssue(
                    host + ":" + port, "", "MISSING_HSTS",
                    "Missing Strict-Transport-Security Header",
                    "The HTTPS response does not include a Strict-Transport-Security (HSTS) header.",
                    "Add a Strict-Transport-Security header (e.g., max-age=31536000; includeSubDomains).",
                    url,
                    AuditIssueSeverity.LOW,
                    AuditIssueConfidence.CERTAIN,
                    "CWE-319",
                    reqRes
            );
        }

        // Body checks (bounded to avoid inspecting huge binary payloads)
        String body = responseReceived.bodyToString();
        if (body != null && !body.isEmpty()) {
            String snippet = body.length() > MAX_BODY_INSPECT_CHARS
                    ? body.substring(0, MAX_BODY_INSPECT_CHARS)
                    : body;

            // 3. Exposed .git/HEAD
            if (responseReceived.statusCode() == 200
                    && path.toLowerCase(Locale.ROOT).endsWith(".git/head")
                    && snippet.startsWith("ref: refs/")) {
                reportIssue(
                        host, path, "EXPOSED_GIT_HEAD",
                        "Exposed Git Repository (.git/HEAD)",
                        "The server returned HTTP 200 for .git/HEAD containing a Git ref pointer (ref: refs/).",
                        "Block public access to .git directories in web server configuration and remove exposed repository metadata.",
                        url,
                        AuditIssueSeverity.HIGH,
                        AuditIssueConfidence.CERTAIN,
                        "CWE-538",
                        reqRes
                );
            }

            // 4. Stack trace / SQL syntax error disclosure (skip static/binary assets)
            if (!LorikeetAPI.isStaticOrBinaryAsset(url, responseReceived)) {
                Matcher errorMatcher = ERROR_PATTERN.matcher(snippet);
                if (errorMatcher.find()) {
                    String match = errorMatcher.group();
                    reportIssue(
                            host, path, "ERROR_DISCLOSURE",
                            "Detailed Error / Stack Trace Disclosure",
                            "The response contains a high-signal error or stack trace indicator: " + match,
                            "Disable verbose error messages and stack traces in production responses and log details server-side.",
                            url,
                            AuditIssueSeverity.MEDIUM,
                            AuditIssueConfidence.FIRM,
                            "CWE-209",
                            reqRes
                    );
                }
            }
        }

        return ResponseReceivedAction.continueWith(responseReceived);
    }

    private void reportIssue(
            String host,
            String path,
            String type,
            String title,
            String detail,
            String remediation,
            String url,
            AuditIssueSeverity severity,
            AuditIssueConfidence confidence,
            String cweId,
            HttpRequestResponse reqRes) {

        String dedupKey = host + "|" + path + "|" + type;
        if (!reportedKeys.add(dedupKey)) {
            return;
        }

        if (findingsPanel != null) {
            Map<String, String> row = new LinkedHashMap<>();
            row.put("id", "P-" + passiveIdSeq.getAndIncrement());
            row.put("title", title);
            row.put("severity", severityLabel(severity));
            row.put("status", "passive");
            row.put("affected_asset", url);
            row.put("cwe_id", cweId);
            row.put("category", "Passive Correlation");
            row.put("description", detail);
            row.put("remediation", remediation);
            findingsPanel.addPassiveFinding(row);
        }
    }

    private static String extractHost(HttpRequest request, String url) {
        try {
            return LorikeetAPI.parseHostPort(url).host();
        } catch (LorikeetAPI.LorikeetApiException e) {
            return request.httpService() != null ? request.httpService().host() : "";
        }
    }

    private static String severityLabel(AuditIssueSeverity severity) {
        return switch (severity) {
            case HIGH -> "high";
            case MEDIUM -> "medium";
            case LOW -> "low";
            case INFORMATION, FALSE_POSITIVE -> "info";
        };
    }

    private static String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }
}
