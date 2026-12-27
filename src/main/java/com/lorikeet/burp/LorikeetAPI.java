package com.lorikeet.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.PersistedObject;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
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
    // Settings persistence
    // ---------------------------------------------------------------

    /**
     * Loads API URL and key from Burp's persisted storage.
     */
    public void loadSettings() {
        PersistedObject store = burpApi.persistence().extensionData();
        String storedUrl = store.getString(PREF_API_URL);
        String storedKey = store.getString(PREF_API_KEY);
        this.apiUrl = (storedUrl != null && !storedUrl.isBlank()) ? storedUrl : DEFAULT_API_URL;
        this.apiKey = (storedKey != null) ? storedKey : "";
    }

    /**
     * Persists the current API URL and key into Burp's storage.
     *
     * @param url the Lorikeet platform base URL
     * @param key the MCP API key (lkmcp_...)
     */
    public void saveSettings(String url, String key) {
        this.apiUrl = url;
        this.apiKey = key;
        PersistedObject store = burpApi.persistence().extensionData();
        store.setString(PREF_API_URL, url);
        store.setString(PREF_API_KEY, key);
    }

    /** Returns the configured API base URL. */
    public String getApiUrl() {
        return apiUrl;
    }

    /** Returns the configured API key. */
    public String getApiKey() {
        return apiKey;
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
        try {
            String text = callTool("ping", "{}", testApiKey);
            if ("true".equals(extractJsonValue(text, "pong"))) {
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
        return callToolForObjectArray("findings.list", "{}", fields);
    }

    /**
     * Fetches the full body of a single finding (findings.get).
     *
     * @param id the PTaaS finding id
     */
    public Map<String, String> getFinding(int id) {
        String args = "{\"id\":" + id + "}";
        String[] fields = {"id", "project_id", "title", "description", "attack_scenario",
                "remediation", "notes", "category", "severity", "status", "affected_asset",
                "cwe_id", "cvss_score", "evidence", "discovered_at", "resolved_at"};
        return callToolForObject("findings.get", args, fields);
    }

    /**
     * Pushes a finding to the Lorikeet platform (findings.create). The
     * affected_asset must be in scope -- the server will reject it otherwise.
     * Findings land as {@code pending_review} until a human pentester approves
     * them.
     *
     * @param finding a map with title, severity, affected_asset, description,
     *                evidence (all required) and optionally remediation,
     *                category, cwe_id
     */
    public Map<String, String> pushFinding(Map<String, String> finding) {
        StringBuilder args = new StringBuilder("{");
        appendJsonField(args, "title", finding.get("title"), true);
        appendJsonField(args, "severity", finding.get("severity"), false);
        appendJsonField(args, "affected_asset", finding.get("affected_asset"), false);
        appendJsonField(args, "description", finding.getOrDefault("description", ""), false);
        appendJsonField(args, "evidence", finding.getOrDefault("evidence", ""), false);
        if (finding.get("remediation") != null && !finding.get("remediation").isBlank()) {
            appendJsonField(args, "remediation", finding.get("remediation"), false);
        }
        if (finding.get("category") != null && !finding.get("category").isBlank()) {
            appendJsonField(args, "category", finding.get("category"), false);
        }
        if (finding.get("cwe_id") != null && !finding.get("cwe_id").isBlank()) {
            appendJsonField(args, "cwe_id", finding.get("cwe_id"), false);
        }
        args.append("}");

        String[] fields = {"created", "finding_id", "severity", "review_state", "message"};
        return callToolForObject("findings.create", args.toString(), fields);
    }

    /**
     * Checks whether a target is within the company's authorised testing scope
     * (scope.check).
     *
     * @param target a domain, URL, or IP
     */
    public Map<String, String> checkScope(String target) {
        String args = "{\"target\":" + jsonString(target) + "}";
        String text = callTool("scope.check", args);
        Map<String, String> result = new LinkedHashMap<>();
        result.put("verdict", extractJsonValue(text, "verdict"));
        result.put("match_count", String.valueOf(countArrayElements(text, "matches")));
        return result;
    }

    /**
     * Searches the ASM vulnerability knowledge base (kb.search).
     *
     * @param query free-text search query
     * @param limit max rows (1-25)
     */
    public List<Map<String, String>> searchKb(String query, int limit) {
        String args = "{\"q\":" + jsonString(query) + ",\"limit\":" + Math.max(1, Math.min(25, limit)) + "}";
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
        StringBuilder args = new StringBuilder("{\"finding_id\":").append(findingId);
        if (note != null && !note.isBlank()) {
            args.append(",\"note\":").append(jsonString(note));
        }
        args.append("}");
        String[] fields = {"already_open", "request_id", "status", "finding_id", "finding_title", "message"};
        return callToolForObject("retest.request", args.toString(), fields);
    }

    // ---------------------------------------------------------------
    // JSON-RPC transport
    // ---------------------------------------------------------------

    private Map<String, String> callToolForObject(String toolName, String argsJson, String[] fields) {
        String text = callTool(toolName, argsJson);
        Map<String, String> result = new LinkedHashMap<>();
        for (String field : fields) {
            result.put(field, extractJsonValue(text, field));
        }
        return result;
    }

    private List<Map<String, String>> callToolForObjectArray(String toolName, String argsJson, String[] fields) {
        String text = callTool(toolName, argsJson);
        return parseObjectArray(text, fields);
    }

    /**
     * Invokes a single MCP tool via {@code tools/call} and returns the inner
     * JSON payload (the tool's {@code content[0].text}) as a raw string.
     */
    private String callTool(String toolName, String argsJson) {
        return callTool(toolName, argsJson, this.apiKey);
    }

    private String callTool(String toolName, String argsJson, String withApiKey) {
        try {
            String body = "{\"jsonrpc\":\"2.0\",\"id\":" + REQUEST_ID.getAndIncrement()
                    + ",\"method\":\"tools/call\",\"params\":{\"name\":" + jsonString(toolName)
                    + ",\"arguments\":" + argsJson + "}}";

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(mcpEndpoint()))
                    .timeout(TIMEOUT)
                    .header("Authorization", "Bearer " + withApiKey)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .header("User-Agent", "LorikeetBurpExtension/" + LorikeetExtension.VERSION)
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            String raw = response.body();

            if (response.statusCode() == 401) {
                throw new LorikeetApiException("Authentication failed: " + firstNonBlank(
                        extractJsonValue(raw, "message"), "invalid or missing MCP API key"));
            }
            if (hasRpcError(raw)) {
                throw new LorikeetApiException(firstNonBlank(extractJsonValue(raw, "message"), "MCP tool call failed"));
            }
            if (response.statusCode() != 200) {
                throw new LorikeetApiException("HTTP " + response.statusCode() + " from Lorikeet MCP");
            }

            return extractJsonValue(raw, "text");
        } catch (IOException e) {
            throw new LorikeetApiException("Connection failed: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LorikeetApiException("Request interrupted");
        }
    }

    private String mcpEndpoint() {
        String base = apiUrl.endsWith("/") ? apiUrl.substring(0, apiUrl.length() - 1) : apiUrl;
        return base + "/ptaas/mcp/";
    }

    private static String firstNonBlank(String a, String b) {
        return (a != null && !a.isBlank()) ? a : b;
    }

    private static void appendJsonField(StringBuilder sb, String key, String value, boolean first) {
        if (!first) sb.append(",");
        sb.append(jsonString(key)).append(":").append(jsonString(value == null ? "" : value));
    }

    // ---------------------------------------------------------------
    // Minimal JSON helpers (avoids external dependencies)
    // ---------------------------------------------------------------

    /** True if the raw JSON-RPC response carries a top-level `"error"` object. */
    static boolean hasRpcError(String raw) {
        return raw != null && raw.contains("\"error\"") && raw.contains("\"code\"");
    }

    /**
     * Extracts a top-level string/scalar value from a flat JSON object.
     * This is intentionally simplistic -- no nested object support.
     */
    static String extractJsonValue(String json, String key) {
        if (json == null) return "";
        String search = "\"" + key + "\"";
        int idx = json.indexOf(search);
        if (idx == -1) return "";

        int colonIdx = json.indexOf(':', idx + search.length());
        if (colonIdx == -1) return "";

        // Skip whitespace after colon
        int start = colonIdx + 1;
        while (start < json.length() && Character.isWhitespace(json.charAt(start))) {
            start++;
        }
        if (start >= json.length()) return "";

        char first = json.charAt(start);
        if (first == '"') {
            // String value
            int end = findClosingQuote(json, start + 1);
            return unescapeJson(json.substring(start + 1, end));
        } else if (first == 'n') {
            return "";
        } else if (first == '{' || first == '[') {
            // Nested structure -- not needed by any current caller, skip.
            return "";
        } else {
            // Number or boolean
            int end = start;
            while (end < json.length() && json.charAt(end) != ',' && json.charAt(end) != '}' && json.charAt(end) != ']') {
                end++;
            }
            return json.substring(start, end).trim();
        }
    }

    /**
     * Counts the top-level elements of a JSON array under the given key.
     * Returns 0 if the key is absent or not followed by an array.
     */
    static int countArrayElements(String json, String key) {
        if (json == null) return 0;
        String search = "\"" + key + "\"";
        int idx = json.indexOf(search);
        if (idx == -1) return 0;
        int bracketStart = json.indexOf('[', idx);
        if (bracketStart == -1) return 0;
        int bracketEnd = findMatchingBracket(json, bracketStart);
        String inner = json.substring(bracketStart + 1, bracketEnd).trim();
        if (inner.isEmpty()) return 0;

        int depth = 0;
        int count = 1;
        for (int i = 0; i < inner.length(); i++) {
            char c = inner.charAt(i);
            if (c == '"') {
                i = findClosingQuote(inner, i + 1);
            } else if (c == '{' || c == '[') {
                depth++;
            } else if (c == '}' || c == ']') {
                depth--;
            } else if (c == ',' && depth == 0) {
                count++;
            }
        }
        return count;
    }

    /**
     * Parses a JSON array of flat objects, extracting only the given fields
     * from each object. Expects the array under a top-level "data" key or as
     * the root.
     */
    static List<Map<String, String>> parseObjectArray(String json, String[] fields) {
        List<Map<String, String>> results = new ArrayList<>();
        if (json == null || json.isBlank()) return results;

        String arrayJson = json.trim();
        if (arrayJson.startsWith("{")) {
            int dataIdx = arrayJson.indexOf("\"data\"");
            if (dataIdx != -1) {
                int bracketStart = arrayJson.indexOf('[', dataIdx);
                if (bracketStart != -1) {
                    int bracketEnd = findMatchingBracket(arrayJson, bracketStart);
                    arrayJson = arrayJson.substring(bracketStart, bracketEnd + 1);
                }
            }
        }
        if (!arrayJson.startsWith("[")) return results;

        int depth = 0;
        int objStart = -1;
        for (int i = 0; i < arrayJson.length(); i++) {
            char c = arrayJson.charAt(i);
            if (c == '"') {
                i = findClosingQuote(arrayJson, i + 1);
            } else if (c == '{') {
                if (depth == 0) objStart = i;
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0 && objStart != -1) {
                    String objStr = arrayJson.substring(objStart, i + 1);
                    Map<String, String> row = new LinkedHashMap<>();
                    for (String field : fields) {
                        row.put(field, extractJsonValue(objStr, field));
                    }
                    results.add(row);
                    objStart = -1;
                }
            }
        }
        return results;
    }

    private static int findClosingQuote(String s, int start) {
        for (int i = start; i < s.length(); i++) {
            if (s.charAt(i) == '\\') {
                i++; // skip escaped char
            } else if (s.charAt(i) == '"') {
                return i;
            }
        }
        return s.length() - 1;
    }

    private static int findMatchingBracket(String s, int openIdx) {
        int depth = 0;
        for (int i = openIdx; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') {
                i = findClosingQuote(s, i + 1);
            } else if (c == '[') {
                depth++;
            } else if (c == ']') {
                depth--;
                if (depth == 0) return i;
            }
        }
        return s.length() - 1;
    }

    private static String unescapeJson(String s) {
        return s.replace("\\\"", "\"")
                .replace("\\\\", "\\")
                .replace("\\n", "\n")
                .replace("\\t", "\t");
    }

    /** Wraps a string as a JSON string literal with proper escaping. */
    static String jsonString(String value) {
        if (value == null) return "null";
        return "\"" + value.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t") + "\"";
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
