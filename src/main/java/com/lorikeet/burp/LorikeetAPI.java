package com.lorikeet.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.Preferences;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * JSON-RPC 2.0 client for the Lorikeet Security MCP server ({@code /ptaas/mcp/}).
 *
 * <p>There is no separate REST API -- every read/write here is a
 * {@code tools/call} against a named MCP tool, authenticated with a bearer
 * token of the form {@code lkmcp_...}. See
 * https://lorikeetsecurity.com/ptaas/dashboard/mcp-docs for the protocol
 * and tool reference.</p>
 *
 * <p>All public methods are thread-safe and throw {@link LorikeetApiException}
 * on failure. Network calls should be made from background threads (e.g.
 * {@link javax.swing.SwingWorker}) to avoid freezing the Burp UI.</p>
 */
public class LorikeetAPI {

    private static final String PREF_API_URL = "lorikeet.api_url";
    private static final String PREF_API_KEY = "lorikeet.api_key";
    private static final String DEFAULT_API_URL = "https://lorikeetsecurity.com";
    private static final Duration TIMEOUT = Duration.ofSeconds(30);
    private static final AtomicLong REQUEST_ID = new AtomicLong(1);

    static final int MAX_AFFECTED_ASSET_LENGTH = 255;
    static final int MAX_EVIDENCE_LENGTH = 12_000;

    private final MontoyaApi burpApi;
    private final Logging logging;
    private final HttpClient httpClient;

    private volatile String apiUrl;
    private volatile String apiKey;

    /**
     * Creates a new API client, loading persisted settings from Burp.
     *
     * @param burpApi the Montoya API instance
     */
    public LorikeetAPI(MontoyaApi burpApi) {
        this.burpApi = burpApi;
        this.logging = burpApi.logging();
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(TIMEOUT)
                .build();

        loadSettings();
    }

    // ---------------------------------------------------------------
    // Settings persistence & URL validation
    // ---------------------------------------------------------------

    /**
     * Loads API URL and key from Burp's global user-level preferences.
     */
    public void loadSettings() {
        Preferences prefs = burpApi.persistence().preferences();
        String storedUrl = prefs.getString(PREF_API_URL);
        String storedKey = prefs.getString(PREF_API_KEY);
        if (storedUrl != null && !storedUrl.isBlank()) {
            try {
                this.apiUrl = validateBaseUrl(storedUrl);
            } catch (LorikeetApiException e) {
                logging.logToError("Invalid stored API URL, falling back to default: " + e.getMessage());
                this.apiUrl = DEFAULT_API_URL;
            }
        } else {
            this.apiUrl = DEFAULT_API_URL;
        }
        this.apiKey = (storedKey != null) ? storedKey : "";
    }

    /**
     * Validates and persists the API URL and key into Burp's global user-level preferences.
     *
     * @param url the Lorikeet platform base URL
     * @param key the MCP API key (lkmcp_...)
     * @throws LorikeetApiException if the URL is invalid or uses insecure {@code http://} for a non-loopback host
     */
    public void saveSettings(String url, String key) {
        String validatedUrl = validateBaseUrl(url);
        this.apiUrl = validatedUrl;
        this.apiKey = (key != null) ? key : "";
        Preferences prefs = burpApi.persistence().preferences();
        prefs.setString(PREF_API_URL, this.apiUrl);
        prefs.setString(PREF_API_KEY, this.apiKey);
    }

    /** Returns the configured API base URL. */
    public String getApiUrl() {
        return apiUrl;
    }

    /** Returns the configured API key. */
    public String getApiKey() {
        return apiKey;
    }

    /**
     * Validates a Lorikeet platform base URL.
     * Requires {@code https://}, except {@code http://localhost}, {@code http://127.0.0.1},
     * and {@code http://[::1]} which are permitted for local development.
     *
     * @param rawUrl the candidate base URL
     * @return the normalized base URL without trailing slash
     * @throws LorikeetApiException if the URL is blank, malformed, or insecure
     */
    public static String validateBaseUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new LorikeetApiException("API URL must not be blank");
        }
        String trimmed = rawUrl.trim();
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException e) {
            throw new LorikeetApiException("Invalid API URL: " + e.getMessage());
        }

        String scheme = uri.getScheme();
        if (scheme == null || (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme))) {
            throw new LorikeetApiException("API URL must use https:// (or http:// for localhost)");
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new LorikeetApiException("Invalid API URL: missing host");
        }

        if ("http".equalsIgnoreCase(scheme)) {
            String lowerHost = host.toLowerCase(Locale.ROOT);
            boolean isLoopback = "localhost".equals(lowerHost)
                    || "127.0.0.1".equals(lowerHost)
                    || "[::1]".equals(lowerHost)
                    || "::1".equals(lowerHost);
            if (!isLoopback) {
                throw new LorikeetApiException(
                        "Insecure http:// URL is only allowed for localhost, 127.0.0.1, or [::1]; use https://");
            }
        }

        return trimmed.endsWith("/") ? trimmed.substring(0, trimmed.length() - 1) : trimmed;
    }

    /**
     * Parses host, port, and TLS flag from a URL or host[:port] string using {@link URI}.
     * Handles IPv6 literals, userinfo, missing paths, and default ports (443/80).
     *
     * @param rawUrl the URL to parse
     * @return parsed {@link HostPort}
     * @throws LorikeetApiException if the URL cannot be parsed or has no host
     */
    public static HostPort parseHostPort(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new LorikeetApiException("URL must not be blank");
        }
        String trimmed = rawUrl.trim();
        String normalized = trimmed.contains("://") ? trimmed : "https://" + trimmed;
        URI uri;
        try {
            uri = URI.create(normalized);
        } catch (IllegalArgumentException e) {
            throw new LorikeetApiException("Invalid URL: " + e.getMessage());
        }

        String scheme = uri.getScheme();
        boolean https = scheme == null || !"http".equalsIgnoreCase(scheme);

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new LorikeetApiException("Cannot determine host from URL: " + rawUrl);
        }

        int port = uri.getPort();
        if (port == -1) {
            port = https ? 443 : 80;
        }
        return new HostPort(host, port, https);
    }

    // ---------------------------------------------------------------
    // Tool-backed API methods
    // ---------------------------------------------------------------

    /**
     * Tests the MCP connection and token by calling the {@code ping} tool.
     *
     * @return a human-readable status message
     */
    public String authenticate(String testApiKey) {
        return authenticate(this.apiUrl, testApiKey);
    }

    /**
     * Tests the MCP connection and token against an explicit base URL without
     * overwriting persisted settings.
     *
     * @return {@code "OK"} on success, or a human-readable error message
     */
    public String authenticate(String testApiUrl, String testApiKey) {
        try {
            String text = callTool("ping", Map.of(), testApiUrl, testApiKey);
            Map<String, Object> parsed = parseJsonObjectOrEmpty(text);
            if (Boolean.TRUE.equals(parsed.get("pong")) || "true".equals(JsonCodec.asString(parsed.get("pong")))) {
                return "OK";
            }
            return "Unexpected response from server";
        } catch (LorikeetApiException e) {
            return e.getMessage();
        }
    }

    /**
     * Lists PTaaS pentest findings for the authenticated company (findings.list).
     * Returns at most 50 summary rows -- use {@link #getFinding(int)} for the
     * full body of a specific finding.
     */
    public List<Map<String, String>> getFindings() {
        String[] fields = {"id", "project_id", "title", "severity", "status",
                "affected_asset", "category", "cwe_id", "cvss_score", "discovered_at"};
        return callToolForObjectArray("findings.list", Map.of(), fields);
    }

    /**
     * Searches PTaaS pentest findings using an optional query string (findings.list).
     *
     * @param query optional search query; if null or blank, lists default findings
     * @return list of {@link Finding} models
     */
    public List<Finding> searchFindings(String query) {
        Map<String, Object> args = new LinkedHashMap<>();
        if (query != null && !query.isBlank()) {
            args.put("q", query.trim());
        }
        String text = callTool("findings.list", args);
        List<Map<String, Object>> rows = extractObjectList(text);
        List<Finding> results = new ArrayList<>(rows.size());
        for (Map<String, Object> row : rows) {
            results.add(Finding.fromMap(row));
        }
        return results;
    }

    /**
     * Fetches the full body of a single finding (findings.get).
     *
     * @param id the PTaaS finding id
     */
    public Map<String, String> getFinding(int id) {
        String[] fields = {"id", "project_id", "title", "description", "attack_scenario",
                "remediation", "notes", "category", "severity", "status", "affected_asset",
                "cwe_id", "cvss_score", "evidence", "discovered_at", "resolved_at"};
        return callToolForObject("findings.get", Map.of("id", id), fields);
    }

    /**
     * Fetches the full body of a single finding as a {@link Finding} model (findings.get).
     *
     * @param findingId the PTaaS finding id
     * @return the {@link Finding} detail
     */
    public Finding getFindingDetail(String findingId) {
        if (findingId == null || findingId.isBlank()) {
            throw new LorikeetApiException("Finding ID must not be blank");
        }
        String trimmed = findingId.trim();
        Object idArg;
        try {
            idArg = Integer.parseInt(trimmed);
        } catch (NumberFormatException e) {
            idArg = trimmed;
        }
        String text = callTool("findings.get", Map.of("id", idArg));
        Map<String, Object> parsed = parseJsonObjectOrEmpty(text);
        return Finding.fromMap(parsed);
    }

    /**
     * Pushes a finding to the Lorikeet platform (findings.create). The
     * affected_asset must be in scope -- the server will reject it otherwise.
     * Findings land as {@code pending_review} until a human pentester approves
     * them (in which case {@code finding_id} may be omitted).
     *
     * @param finding a map with title, severity, affected_asset, description,
     *                evidence (all required) and optionally remediation,
     *                category, cwe_id
     */
    public Map<String, String> pushFinding(Map<String, String> finding) {
        Map<String, Object> args = new LinkedHashMap<>();
        args.put("title", finding.getOrDefault("title", ""));
        args.put("severity", finding.getOrDefault("severity", ""));
        args.put("affected_asset", truncate(finding.get("affected_asset"), MAX_AFFECTED_ASSET_LENGTH));
        args.put("description", finding.getOrDefault("description", ""));
        args.put("evidence", truncate(finding.getOrDefault("evidence", ""), MAX_EVIDENCE_LENGTH));

        String remediation = finding.get("remediation");
        if (remediation != null && !remediation.isBlank()) {
            args.put("remediation", remediation);
        }
        String category = finding.get("category");
        if (category != null && !category.isBlank()) {
            args.put("category", category);
        }
        String cweId = finding.get("cwe_id");
        if (cweId != null && !cweId.isBlank()) {
            args.put("cwe_id", cweId);
        }

        String text = callTool("findings.create", args);
        Map<String, Object> parsed = parseJsonObjectOrEmpty(text);
        Map<String, String> result = new LinkedHashMap<>();
        String[] fields = {"created", "finding_id", "severity", "review_state", "message"};
        for (String field : fields) {
            result.put(field, JsonCodec.asString(parsed.get(field)));
        }
        return result;
    }

    /**
     * Checks whether a target is within the company's authorised testing scope
     * (scope.check).
     *
     * @param target a domain, URL, or IP
     */
    public Map<String, String> checkScope(String target) {
        Map<String, Object> args = Map.of("target", target != null ? target : "");
        String text = callTool("scope.check", args);
        Map<String, Object> parsed = parseJsonObjectOrEmpty(text);
        Map<String, String> result = new LinkedHashMap<>();
        result.put("verdict", JsonCodec.asString(parsed.get("verdict")));
        Object matchesObj = parsed.get("matches");
        int matchCount = (matchesObj instanceof List<?> list) ? list.size() : 0;
        result.put("match_count", String.valueOf(matchCount));
        return result;
    }

    /**
     * Searches the ASM vulnerability knowledge base (kb.search).
     *
     * @param query free-text search query
     * @param limit max rows (1-25)
     */
    public List<Map<String, String>> searchKb(String query, int limit) {
        Map<String, Object> args = new LinkedHashMap<>();
        args.put("q", query != null ? query : "");
        args.put("limit", Math.max(1, Math.min(25, limit)));
        String[] fields = {"id", "source", "source_id", "title", "severity", "category", "cwe_id", "snippet"};
        return callToolForObjectArray("kb.search", args, fields);
    }

    /**
     * Requests a retest of a finding believed to be fixed (retest.request).
     * Does not mutate the finding itself.
     *
     * @param findingId the PTaaS finding id
     * @param note      optional context for the tester
     */
    public Map<String, String> requestRetest(int findingId, String note) {
        Map<String, Object> args = new LinkedHashMap<>();
        args.put("finding_id", findingId);
        if (note != null && !note.isBlank()) {
            args.put("note", note);
        }
        String[] fields = {"already_open", "request_id", "status", "finding_id", "finding_title", "message"};
        return callToolForObject("retest.request", args, fields);
    }

    // ---------------------------------------------------------------
    // JSON-RPC transport
    // ---------------------------------------------------------------

    private Map<String, String> callToolForObject(String toolName, Map<String, Object> args, String[] fields) {
        String text = callTool(toolName, args);
        Map<String, Object> parsed = parseJsonObjectOrEmpty(text);
        return pickFields(parsed, fields);
    }

    private List<Map<String, String>> callToolForObjectArray(String toolName, Map<String, Object> args, String[] fields) {
        String text = callTool(toolName, args);
        List<Map<String, Object>> rows = extractObjectList(text);
        List<Map<String, String>> results = new ArrayList<>(rows.size());
        for (Map<String, Object> row : rows) {
            results.add(pickFields(row, fields));
        }
        return results;
    }

    /**
     * Invokes a single MCP tool via {@code tools/call} and returns the inner
     * JSON payload (the tool's {@code content[0].text}) as a raw string.
     */
    private String callTool(String toolName, Map<String, Object> args) {
        return callTool(toolName, args, this.apiUrl, this.apiKey);
    }

    private String callTool(String toolName, Map<String, Object> args, String withApiUrl, String withApiKey) {
        try {
            Map<String, Object> params = new LinkedHashMap<>();
            params.put("name", toolName);
            params.put("arguments", args != null ? args : Map.of());

            Map<String, Object> rpcBody = new LinkedHashMap<>();
            rpcBody.put("jsonrpc", "2.0");
            rpcBody.put("id", REQUEST_ID.getAndIncrement());
            rpcBody.put("method", "tools/call");
            rpcBody.put("params", params);

            if (withApiKey == null || withApiKey.isBlank()) {
                throw new LorikeetApiException("No API token configured. Open the Settings tab and enter your lkmcp_... token.");
            }
            String body = JsonCodec.stringify(rpcBody);
            URI endpoint = URI.create(mcpEndpoint(withApiUrl));

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(endpoint)
                    .timeout(TIMEOUT)
                    .header("Authorization", "Bearer " + withApiKey.trim())
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .header("User-Agent", "LorikeetBurpExtension/" + LorikeetExtension.VERSION)
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            String raw = response.body();

            Map<String, Object> parsed = null;
            if (raw != null && !raw.isBlank()) {
                try {
                    Object decoded = JsonCodec.parse(raw);
                    if (decoded instanceof Map<?, ?> map) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> cast = (Map<String, Object>) map;
                        parsed = cast;
                    }
                } catch (IllegalArgumentException ignored) {
                    // Non-JSON error body (e.g. reverse proxy HTML error page)
                }
            }

            if (response.statusCode() == 401) {
                throw new LorikeetApiException("Authentication failed: " + firstNonBlank(
                        extractErrorMessage(parsed), "invalid or missing MCP API key"));
            }
            if (parsed != null && parsed.get("error") instanceof Map<?, ?>) {
                throw new LorikeetApiException(firstNonBlank(
                        extractErrorMessage(parsed), "MCP tool call failed"));
            }
            if (response.statusCode() != 200) {
                throw new LorikeetApiException("HTTP " + response.statusCode() + " from Lorikeet MCP");
            }
            if (parsed == null) {
                throw new LorikeetApiException("Invalid JSON response from Lorikeet MCP");
            }

            String text = extractMcpText(parsed);
            if (isMcpResultError(parsed)) {
                throw new LorikeetApiException(firstNonBlank(text, "MCP tool returned an error"));
            }
            return text;
        } catch (IOException e) {
            throw new LorikeetApiException("Connection failed: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LorikeetApiException("Request interrupted");
        }
    }

    private static String mcpEndpoint(String baseUrl) {
        String base = validateBaseUrl(baseUrl);
        return base + "/ptaas/mcp/";
    }

    private static String firstNonBlank(String a, String b) {
        return (a != null && !a.isBlank()) ? a : b;
    }

    private static String truncate(String value, int maxLength) {
        if (value == null) {
            return "";
        }
        return value.length() <= maxLength ? value : value.substring(0, maxLength);
    }

    private static String extractErrorMessage(Map<String, Object> parsed) {
        if (parsed == null) {
            return "";
        }
        Object err = parsed.get("error");
        if (err instanceof Map<?, ?> errMap) {
            String msg = JsonCodec.asString(errMap.get("message"));
            if (!msg.isBlank()) {
                return msg;
            }
        }
        return JsonCodec.asString(parsed.get("message"));
    }

    private static boolean isMcpResultError(Map<String, Object> parsed) {
        Object result = parsed.get("result");
        if (result instanceof Map<?, ?> resultMap) {
            return Boolean.TRUE.equals(resultMap.get("isError"));
        }
        return false;
    }

    private static String extractMcpText(Map<String, Object> parsed) {
        Object result = parsed.get("result");
        if (result instanceof Map<?, ?> resultMap) {
            Object content = resultMap.get("content");
            if (content instanceof List<?> items && !items.isEmpty()) {
                Object first = items.get(0);
                if (first instanceof Map<?, ?> firstMap) {
                    return JsonCodec.asString(firstMap.get("text"));
                }
            }
            if (resultMap.containsKey("text")) {
                return JsonCodec.asString(resultMap.get("text"));
            }
        }
        return JsonCodec.asString(parsed.get("text"));
    }

    private static Map<String, Object> parseJsonObjectOrEmpty(String text) {
        if (text == null || text.isBlank()) {
            return Map.of();
        }
        try {
            return JsonCodec.parseObject(text);
        } catch (IllegalArgumentException e) {
            throw new LorikeetApiException("Unexpected non-JSON payload from MCP tool: " + e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> extractObjectList(String text) {
        if (text == null || text.isBlank()) {
            return List.of();
        }
        Object parsed;
        try {
            parsed = JsonCodec.parse(text);
        } catch (IllegalArgumentException e) {
            throw new LorikeetApiException("Unexpected non-JSON list payload from MCP tool: " + e.getMessage());
        }

        List<?> rawList = null;
        if (parsed instanceof List<?> list) {
            rawList = list;
        } else if (parsed instanceof Map<?, ?> map) {
            Object data = map.get("data");
            if (data instanceof List<?> list) {
                rawList = list;
            }
        }
        if (rawList == null) {
            return List.of();
        }

        List<Map<String, Object>> results = new ArrayList<>(rawList.size());
        for (Object item : rawList) {
            if (item instanceof Map<?, ?> row) {
                results.add((Map<String, Object>) row);
            }
        }
        return results;
    }

    private static Map<String, String> pickFields(Map<String, Object> source, String[] fields) {
        Map<String, String> result = new LinkedHashMap<>();
        for (String field : fields) {
            result.put(field, JsonCodec.asString(source.get(field)));
        }
        return result;
    }

    // ---------------------------------------------------------------
    // Data models & exceptions
    // ---------------------------------------------------------------

    /**
     * Parsed host, port, and TLS flag from a target URL.
     */
    public record HostPort(String host, int port, boolean https) {
    }

    /**
     * Structured representation of a Lorikeet PTaaS finding.
     */
    public static final class Finding {
        private final String id;
        private final String projectId;
        private final String title;
        private final String description;
        private final String attackScenario;
        private final String remediation;
        private final String notes;
        private final String category;
        private final String severity;
        private final String status;
        private final String affectedAsset;
        private final String cweId;
        private final String cvssScore;
        private final String evidence;
        private final String discoveredAt;
        private final String resolvedAt;

        public Finding(
                String id,
                String projectId,
                String title,
                String description,
                String attackScenario,
                String remediation,
                String notes,
                String category,
                String severity,
                String status,
                String affectedAsset,
                String cweId,
                String cvssScore,
                String evidence,
                String discoveredAt,
                String resolvedAt) {
            this.id = nonNull(id);
            this.projectId = nonNull(projectId);
            this.title = nonNull(title);
            this.description = nonNull(description);
            this.attackScenario = nonNull(attackScenario);
            this.remediation = nonNull(remediation);
            this.notes = nonNull(notes);
            this.category = nonNull(category);
            this.severity = nonNull(severity);
            this.status = nonNull(status);
            this.affectedAsset = nonNull(affectedAsset);
            this.cweId = nonNull(cweId);
            this.cvssScore = nonNull(cvssScore);
            this.evidence = nonNull(evidence);
            this.discoveredAt = nonNull(discoveredAt);
            this.resolvedAt = nonNull(resolvedAt);
        }

        public static Finding fromMap(Map<String, ?> map) {
            if (map == null) {
                return new Finding("", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "");
            }
            return new Finding(
                    JsonCodec.asString(map.get("id")),
                    JsonCodec.asString(map.get("project_id")),
                    JsonCodec.asString(map.get("title")),
                    JsonCodec.asString(map.get("description")),
                    JsonCodec.asString(map.get("attack_scenario")),
                    JsonCodec.asString(map.get("remediation")),
                    JsonCodec.asString(map.get("notes")),
                    JsonCodec.asString(map.get("category")),
                    JsonCodec.asString(map.get("severity")),
                    JsonCodec.asString(map.get("status")),
                    JsonCodec.asString(map.get("affected_asset")),
                    JsonCodec.asString(map.get("cwe_id")),
                    JsonCodec.asString(map.get("cvss_score")),
                    JsonCodec.asString(map.get("evidence")),
                    JsonCodec.asString(map.get("discovered_at")),
                    JsonCodec.asString(map.get("resolved_at"))
            );
        }

        public String getId() { return id; }
        public String getProjectId() { return projectId; }
        public String getTitle() { return title; }
        public String getDescription() { return description; }
        public String getAttackScenario() { return attackScenario; }
        public String getRemediation() { return remediation; }
        public String getNotes() { return notes; }
        public String getCategory() { return category; }
        public String getSeverity() { return severity; }
        public String getStatus() { return status; }
        public String getAffectedAsset() { return affectedAsset; }
        public String getCweId() { return cweId; }
        public String getCvssScore() { return cvssScore; }
        public String getEvidence() { return evidence; }
        public String getDiscoveredAt() { return discoveredAt; }
        public String getResolvedAt() { return resolvedAt; }

        private static String nonNull(String s) {
            return s == null ? "" : s;
        }
    }

    /**
     * Thrown when an MCP call fails (transport error, HTTP error, or a
     * JSON-RPC {@code error} response). {@link #getMessage()} is safe to
     * show directly to the user.
     */
    public static class LorikeetApiException extends RuntimeException {
        public LorikeetApiException(String message) {
            super(message);
        }
    }
}
