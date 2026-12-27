package com.lorikeet.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.ScanCheck;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Montoya {@link ScanCheck} performing passive response analysis for
 * high-signal security misconfigurations and information disclosures.
 */
public class LorikeetScanCheck implements ScanCheck {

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

    @SuppressWarnings("unused")
    private final MontoyaApi api;

    /**
     * Creates a new passive scan check.
     *
     * @param api the Montoya API instance
     */
    public LorikeetScanCheck(MontoyaApi api) {
        this.api = api;
    }

    @Override
    public AuditResult activeAudit(HttpRequestResponse baseRequestResponse, AuditInsertionPoint auditInsertionPoint) {
        return AuditResult.auditResult(List.of());
    }

    @Override
    public AuditResult passiveAudit(HttpRequestResponse baseRequestResponse) {
        if (baseRequestResponse == null
                || baseRequestResponse.request() == null
                || baseRequestResponse.response() == null) {
            return AuditResult.auditResult(List.of());
        }

        HttpRequest request = baseRequestResponse.request();
        HttpResponse response = baseRequestResponse.response();
        String url = request.url();
        if (url == null || url.isBlank() || !api.scope().isInScope(url)) {
            return AuditResult.auditResult(List.of());
        }

        String path = request.pathWithoutQuery() != null ? request.pathWithoutQuery() : "/";
        List<AuditIssue> issues = new ArrayList<>();

        // 1. CORS wildcard with credentials (browsers block credentialed ACAO: * per Fetch spec)
        String acao = response.headerValue("Access-Control-Allow-Origin");
        String acac = response.headerValue("Access-Control-Allow-Credentials");
        if ("*".equals(acao != null ? acao.trim() : "")
                && "true".equalsIgnoreCase(acac != null ? acac.trim() : "")) {
            issues.add(buildIssue(
                    "CORS Misconfiguration: Wildcard Origin with Credentials",
                    "The response includes both Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true.",
                    "Avoid combining wildcard origins with Access-Control-Allow-Credentials: true. Restrict Access-Control-Allow-Origin to explicit trusted origins.",
                    url,
                    AuditIssueSeverity.LOW,
                    AuditIssueConfidence.FIRM,
                    baseRequestResponse
            ));
        }

        // 2. Missing Strict-Transport-Security on HTTPS
        if (request.httpService() != null
                && request.httpService().secure()
                && !response.hasHeader("Strict-Transport-Security")) {
            issues.add(buildIssue(
                    "Missing Strict-Transport-Security Header",
                    "The HTTPS response does not include a Strict-Transport-Security (HSTS) header.",
                    "Add a Strict-Transport-Security header (e.g., max-age=31536000; includeSubDomains).",
                    url,
                    AuditIssueSeverity.LOW,
                    AuditIssueConfidence.CERTAIN,
                    baseRequestResponse
            ));
        }

        // Body checks (bounded to avoid inspecting huge binary payloads)
        String body = response.bodyToString();
        if (body != null && !body.isEmpty()) {
            String snippet = body.length() > MAX_BODY_INSPECT_CHARS
                    ? body.substring(0, MAX_BODY_INSPECT_CHARS)
                    : body;

            // 3. Exposed .git/HEAD
            if (response.statusCode() == 200
                    && path.toLowerCase(Locale.ROOT).endsWith(".git/head")
                    && snippet.startsWith("ref: refs/")) {
                issues.add(buildIssue(
                        "Exposed Git Repository (.git/HEAD)",
                        "The server returned HTTP 200 for .git/HEAD containing a Git ref pointer (ref: refs/).",
                        "Block public access to .git directories in web server configuration and remove exposed repository metadata.",
                        url,
                        AuditIssueSeverity.HIGH,
                        AuditIssueConfidence.CERTAIN,
                        baseRequestResponse
                ));
            }

            // 4. Stack trace / SQL syntax error disclosure (skip static/binary assets)
            if (!LorikeetAPI.isStaticOrBinaryAsset(url, response)) {
                Matcher errorMatcher = ERROR_PATTERN.matcher(snippet);
                if (errorMatcher.find()) {
                    String match = errorMatcher.group();
                    issues.add(buildIssue(
                            "Detailed Error / Stack Trace Disclosure",
                            "The response contains a high-signal error or stack trace indicator: " + match,
                            "Disable verbose error messages and stack traces in production responses and log details server-side.",
                            url,
                            AuditIssueSeverity.MEDIUM,
                            AuditIssueConfidence.FIRM,
                            baseRequestResponse
                    ));
                }
            }
        }

        return AuditResult.auditResult(issues);
    }

    @Override
    public ConsolidationAction consolidateIssues(AuditIssue existingIssue, AuditIssue newIssue) {
        if (existingIssue == null || newIssue == null) {
            return ConsolidationAction.KEEP_BOTH;
        }
        if (Objects.equals(existingIssue.name(), newIssue.name())
                && Objects.equals(
                        LorikeetAPI.normalizeUrlWithoutQuery(existingIssue.baseUrl()),
                        LorikeetAPI.normalizeUrlWithoutQuery(newIssue.baseUrl()))) {
            return ConsolidationAction.KEEP_EXISTING;
        }
        return ConsolidationAction.KEEP_BOTH;
    }

    private static AuditIssue buildIssue(
            String title,
            String detail,
            String remediation,
            String url,
            AuditIssueSeverity severity,
            AuditIssueConfidence confidence,
            HttpRequestResponse reqRes) {
        return AuditIssue.auditIssue(
                title,
                "<p>" + escapeHtml(detail) + "</p><!-- lorikeet-extension -->",
                "<p>" + escapeHtml(remediation) + "</p>",
                url,
                severity,
                confidence,
                null,
                null,
                severity,
                List.of(reqRes)
        );
    }

    private static String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }
}
