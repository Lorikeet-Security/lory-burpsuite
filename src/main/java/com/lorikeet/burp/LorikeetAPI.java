package com.lorikeet.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.Preferences;
import burp.api.montoya.scanner.audit.issues.AuditIssue;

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
import java.util.Objects;
import java.util.Set;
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
    private static final String PREF_ENGAGEMENT_ID = "lorikeet.engagement_id";
    private static final String PREF_SCOPES = "lorikeet.scopes";
    private static final String DEFAULT_API_URL = "https://lorikeetsecurity.com";
    private static final Duration TIMEOUT = Duration.ofSeconds(30);
    private static final Duration LORY_REVIEW_TIMEOUT = Duration.ofSeconds(60);
    private static final AtomicLong REQUEST_ID = new AtomicLong(1);

    static final int MAX_AFFECTED_ASSET_LENGTH = 255;
    static final int MAX_EVIDENCE_LENGTH = 12_000;
    static final int MAX_LORY_CODE_LENGTH = 48_000;
    public static final int MAX_SCAN_TRAFFIC_LENGTH = 48 * 1024;

    private final MontoyaApi burpApi;
    private final Logging logging;
    private final HttpClient httpClient;

    private volatile String apiUrl;
    private volatile String apiKey;
    private volatile String savedEngagementId = "";
    private volatile String savedScopes = "";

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
        String storedEngagementId = prefs.getString(PREF_ENGAGEMENT_ID);
        this.savedEngagementId = (storedEngagementId != null) ? storedEngagementId.trim() : "";
        String storedScopes = prefs.getString(PREF_SCOPES);
        this.savedScopes = (storedScopes != null) ? storedScopes.trim() : "";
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

    /** Returns {@code true} if a non-blank API key is configured. */
    public boolean isConfigured() {
        return apiKey != null && !apiKey.isBlank();
    }

    /** Returns the last saved engagement ID, or empty string if none. */
    public String getSavedEngagementId() {
        return savedEngagementId;
    }

    /** Persists the engagement ID in Burp's global user-level preferences. */
    public void saveEngagementId(String engagementId) {
        this.savedEngagementId = (engagementId != null) ? engagementId.trim() : "";
        burpApi.persistence().preferences().setString(PREF_ENGAGEMENT_ID, this.savedEngagementId);
    }

    /** Returns the comma-separated scopes reported by the last {@code ping} check. */
    public String getSavedScopes() {
        return savedScopes;
    }

    /** Returns {@code true} if the connected token carries the given MCP scope. */
    public boolean hasScope(String scope) {
        if (scope == null || scope.isBlank() || savedScopes == null || savedScopes.isBlank()) {
            return false;
        }
        String target = scope.trim().toLowerCase(Locale.ROOT);
        for (String part : savedScopes.split(",")) {
            if (part.trim().toLowerCase(Locale.ROOT).equals(target)) {
                return true;
            }
        }
        return false;
    }

    /** Returns {@code true} when the token has {@code findings:write} (Consultant / Admin mode). */
    public boolean isConsultantMode() {
        return hasScope("findings:write");
    }

    /** Returns {@code true} when the token can request retests ({@code retest:request} or Consultant mode). */
    public boolean canRequestRetest() {
        return hasScope("retest:request") || isConsultantMode();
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
            authenticateDetailed(testApiUrl, testApiKey);
            return "OK";
        } catch (LorikeetApiException e) {
            return e.getMessage();
        }
    }

    /**
     * Tests the MCP connection and token against the configured base URL,
     * returning parsed metadata from the {@code ping} response.
     *
     * @return map containing {@code company_id}, {@code token_prefix}, {@code scopes}, and {@code summary}
     */
    public Map<String, String> authenticateDetailed(String testApiKey) {
        return authenticateDetailed(this.apiUrl, testApiKey);
    }

    /**
     * Tests the MCP connection and token against an explicit base URL without
     * overwriting persisted settings, returning parsed metadata from {@code ping}.
     *
     * @return map containing {@code company_id}, {@code token_prefix}, {@code scopes}, and {@code summary}
     * @throws LorikeetApiException if authentication or transport fails
     */
    public Map<String, String> authenticateDetailed(String testApiUrl, String testApiKey) {
        String text = callTool("ping", Map.of(), testApiUrl, testApiKey);
        Map<String, String> parsed = parsePingResponse(text);
        String scopes = parsed.getOrDefault("scopes", "");
        this.savedScopes = scopes;
        burpApi.persistence().preferences().setString(PREF_SCOPES, scopes);
        return parsed;
    }

    static Map<String, String> parsePingResponse(String text) {
        Map<String, Object> parsed = parseJsonObjectOrEmpty(text);
        if (!Boolean.TRUE.equals(parsed.get("pong")) && !"true".equals(JsonCodec.asString(parsed.get("pong")))) {
            throw new LorikeetApiException("Unexpected response from server");
        }

        String companyId = JsonCodec.asString(parsed.get("company_id"));
        String tokenPrefix = JsonCodec.asString(parsed.get("token_prefix"));
        String scopes = formatScopes(parsed.get("scopes"));

        List<String> parts = new ArrayList<>();
        if (!companyId.isBlank()) {
            parts.add("company " + companyId);
        }
        if (!tokenPrefix.isBlank()) {
            parts.add("token " + tokenPrefix);
        }
        if (!scopes.isBlank()) {
            parts.add("scopes: " + scopes);
        }
        String summary = parts.isEmpty()
                ? "Connected"
                : "Connected (" + String.join(" | ", parts) + ")";

        Map<String, String> result = new LinkedHashMap<>();
        result.put("company_id", companyId);
        result.put("token_prefix", tokenPrefix);
        result.put("scopes", scopes);
        result.put("summary", summary);
        return result;
    }

    private static String formatScopes(Object scopesObj) {
        if (scopesObj instanceof List<?> list) {
            List<String> items = new ArrayList<>();
            for (Object item : list) {
                String s = JsonCodec.asString(item).trim();
                if (!s.isEmpty()) {
                    items.add(s);
                }
            }
            return String.join(", ", items);
        }
        return JsonCodec.asString(scopesObj).trim();
    }

    /**
     * Searches findings across stores for the authenticated company (findings.search).
     * Returns at most 50 summary rows -- use {@link #getFinding(String)} for the
     * full body of a specific finding.
     */
    public List<Map<String, String>> getFindings() {
        return getFindings(null, null, null, null, 50);
    }

    /**
     * Searches findings across Lorikeet stores ({@code pentest}, {@code engagement},
     * {@code incident}) using {@code findings.search}.
     *
     * @param store    optional store filter ({@code pentest}, {@code engagement}, {@code incident})
     * @param severity optional severity filter
     * @param status   optional status filter
     * @param query    optional search query
     * @param limit    maximum number of findings to return (ignored if {@code <= 0})
     * @return list of finding summary maps ({@code id}, {@code store}, {@code title},
     * {@code severity}, {@code status}, {@code affected_asset}, {@code cwe})
     */
    public List<Map<String, String>> getFindings(String store, String severity, String status, String query, int limit) {
        return getFindings(store, severity, status, query, limit, null);
    }

    /**
     * Searches findings across Lorikeet stores ({@code pentest}, {@code engagement},
     * {@code incident}) or a specific PTaaS project using {@code findings.search}.
     *
     * @param store     optional store filter ({@code pentest}, {@code engagement}, {@code incident})
     * @param severity  optional severity filter
     * @param status    optional status filter
     * @param query     optional search query
     * @param limit     maximum number of findings to return (ignored if {@code <= 0})
     * @param projectId optional Talon PTaaS project ID (ignored if {@code null} or {@code <= 0})
     * @return list of finding summary maps ({@code id}, {@code store}, {@code title},
     * {@code severity}, {@code status}, {@code affected_asset}, {@code cwe}, {@code project_id})
     */
    public List<Map<String, String>> getFindings(
            String store,
            String severity,
            String status,
            String query,
            int limit,
            Integer projectId) {
        Map<String, Object> args = new LinkedHashMap<>();
        String normalizedStore = normalizeStore(store);
        if (!normalizedStore.isBlank() && !"all".equals(normalizedStore)) {
            args.put("store", normalizedStore);
        }
        if (severity != null && !severity.isBlank()) {
            args.put("severity", severity.trim());
        }
        if (status != null && !status.isBlank()) {
            args.put("status", status.trim());
        }
        if (query != null && !query.isBlank()) {
            args.put("q", query.trim());
        }
        if (limit > 0) {
            args.put("limit", limit);
        }
        if (projectId != null && projectId > 0) {
            args.put("project_id", projectId);
        }

        String text = callTool("findings.search", args);
        List<Map<String, Object>> rows = extractObjectList(text);
        List<Map<String, String>> results = new ArrayList<>(rows.size());
        for (Map<String, Object> row : rows) {
            Map<String, String> item = new LinkedHashMap<>();
            String ref = firstNonBlank(JsonCodec.asString(row.get("ref")), JsonCodec.asString(row.get("id")));
            String cwe = firstNonBlank(JsonCodec.asString(row.get("cwe")), JsonCodec.asString(row.get("cwe_id")));
            item.put("id", ref);
            item.put("store", JsonCodec.asString(row.get("store")));
            item.put("title", JsonCodec.asString(row.get("title")));
            item.put("severity", JsonCodec.asString(row.get("severity")));
            item.put("status", JsonCodec.asString(row.get("status")));
            item.put("affected_asset", JsonCodec.asString(row.get("affected_asset")));
            item.put("cwe", cwe);
            item.put("cwe_id", cwe);
            String rowProjectId = JsonCodec.asString(row.get("project_id"));
            if (!rowProjectId.isBlank()) {
                item.put("project_id", rowProjectId);
            }
            results.add(item);
        }
        return results;
    }

    /**
     * Searches findings across Lorikeet stores using {@code findings.search}.
     *
     * @param store store filter, or null/blank for all
     * @param query optional search query; may be null or blank
     * @param limit maximum number of findings to return
     * @return list of finding summary maps
     */
    public List<Map<String, String>> getFindings(String store, String query, int limit) {
        return getFindings(store, null, null, query, limit);
    }

    /**
     * Convenience overload of {@link #getFindings(String, String, int)} with no query and limit 100.
     */
    public List<Map<String, String>> getFindings(String store) {
        return getFindings(store, null, null, null, 100);
    }

    /**
     * Searches findings using an optional query string (findings.search).
     *
     * @param query optional search query; if null or blank, lists default findings
     * @return list of {@link Finding} models
     */
    public List<Finding> searchFindings(String query) {
        Map<String, Object> args = new LinkedHashMap<>();
        if (query != null && !query.isBlank()) {
            args.put("q", query.trim());
        }
        String text = callTool("findings.search", args);
        List<Map<String, Object>> rows = extractObjectList(text);
        List<Finding> results = new ArrayList<>(rows.size());
        for (Map<String, Object> row : rows) {
            results.add(Finding.fromMap(row));
        }
        return results;
    }

    /**
     * Fetches the full body of a single finding by numeric ID.
     *
     * @param id the PTaaS finding id
     */
    public Map<String, String> getFinding(int id) {
        return getFinding(String.valueOf(id));
    }

    /**
     * Fetches the full body of a single finding by {@code ref} (e.g. {@code engagement-12},
     * {@code pentest-45}) via {@code findings.detail}, falling back to {@code findings.get}
     * if {@code ref} is purely numeric.
     *
     * @param ref the finding ref or numeric id
     * @return map of finding detail fields
     */
    public Map<String, String> getFinding(String ref) {
        if (ref == null || ref.isBlank()) {
            throw new LorikeetApiException("Finding ID must not be blank");
        }
        String trimmed = ref.trim();
        String text;
        if (isNumeric(trimmed)) {
            text = callTool("findings.get", Map.of("id", Integer.parseInt(trimmed)));
        } else {
            text = callTool("findings.detail", Map.of("ref", trimmed));
        }
        Map<String, Object> parsed = parseJsonObjectOrEmpty(text);
        Map<String, String> result = Finding.fromMap(parsed).toMap();
        if (result.getOrDefault("id", "").isBlank()) {
            result.put("id", trimmed);
        }
        return result;
    }

    /**
     * Fetches the full body of a single finding as a {@link Finding} model.
     *
     * @param findingId the finding ref or numeric id
     * @return the {@link Finding} detail
     */
    public Finding getFindingDetail(String findingId) {
        if (findingId == null || findingId.isBlank()) {
            throw new LorikeetApiException("Finding ID must not be blank");
        }
        String trimmed = findingId.trim();
        String text;
        if (isNumeric(trimmed)) {
            text = callTool("findings.get", Map.of("id", Integer.parseInt(trimmed)));
        } else {
            text = callTool("findings.detail", Map.of("ref", trimmed));
        }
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
        putPositiveIntArg(args, "project_id", finding.get("project_id"));
        putPositiveIntArg(args, "engagement_id", finding.get("engagement_id"));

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
     * Lists affected assets aggregated from findings ({@code findings.assets}).
     *
     * @param limit maximum number of assets to return (ignored if {@code <= 0})
     * @return list of asset summary maps ({@code affected_asset}, {@code findings_count},
     * {@code high_or_above}, {@code scope})
     */
    public List<Map<String, String>> getAssets(int limit) {
        Map<String, Object> args = new LinkedHashMap<>();
        if (limit > 0) {
            args.put("limit", limit);
        }
        String[] fields = {"asset", "affected_asset", "findings_count", "high_or_above", "scope_verdict", "scope"};
        List<Map<String, String>> rows = callToolForObjectArray("findings.assets", args, fields);
        for (Map<String, String> row : rows) {
            String asset = row.getOrDefault("asset", "");
            if (asset.isBlank()) {
                asset = row.getOrDefault("affected_asset", "");
            }
            row.put("affected_asset", asset);
            row.put("asset", asset);

            String verdict = row.getOrDefault("scope_verdict", "");
            if (verdict.isBlank()) {
                verdict = row.getOrDefault("scope", "");
            }
            row.put("scope", verdict.isBlank() ? "unknown" : verdict);
            row.put("scope_verdict", verdict.isBlank() ? "unknown" : verdict);
        }
        return rows;
    }

    /**
     * Lists PTaaS projects for the authenticated company via {@code projects.list}.
     */
    public List<Map<String, String>> getProjects(int limit) {
        Map<String, Object> args = new LinkedHashMap<>();
        if (limit > 0) {
            args.put("limit", limit);
        }
        String[] fields = {"id", "project_name", "project_type", "sow", "status", "start_date", "end_date"};
        return callToolForObjectArray("projects.list", args, fields);
    }

    /**
     * Pulls engagements / projects for the authenticated company via {@code engagements.list}.
     */
    public List<Map<String, String>> getEngagements(int limit) {
        Map<String, Object> args = new LinkedHashMap<>();
        if (limit > 0) {
            args.put("limit", limit);
        }
        String[] fields = {"id", "target_asset", "engagement_types", "depth", "status", "findings_count", "created_at"};
        return callToolForObjectArray("engagements.list", args, fields);
    }

    private static void putPositiveIntArg(Map<String, Object> args, String key, String rawValue) {
        if (rawValue == null || rawValue.isBlank()) {
            return;
        }
        try {
            int parsed = Integer.parseInt(rawValue.trim());
            if (parsed > 0) {
                args.put(key, parsed);
            }
        } catch (NumberFormatException ignored) {
        }
    }

    /**
     * Submits source code or traffic to Lory AI code review via
     * {@code POST {baseUrl}/ptaas/ajax/lory-code-review.php}.
     *
     * @param filename target filename or URL path
     * @param language language hint (e.g. {@code javascript}, {@code php}, {@code python})
     * @param code     code to review (truncated to 48,000 characters)
     * @return list of {@link Finding} instances parsed from {@code findings[]}
     */
    public List<Finding> scanWithLory(String filename, String language, String code) {
        if (this.apiKey == null || this.apiKey.isBlank()) {
            throw new LorikeetApiException("No API token configured. Open the Settings tab and enter your lkmcp_... token.");
        }
        String base = validateBaseUrl(this.apiUrl);
        URI endpoint = URI.create(base + "/ptaas/ajax/lory-code-review.php");

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("code", truncate(code, MAX_LORY_CODE_LENGTH));
        payload.put("language", language != null ? language : "");
        payload.put("filename", filename != null ? filename : "");
        payload.put("start_line", 1);
        payload.put("stream", false);

        String body = JsonCodec.stringify(payload);
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(endpoint)
                    .timeout(LORY_REVIEW_TIMEOUT)
                    .header("Authorization", "Bearer " + this.apiKey.trim())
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
                    parsed = JsonCodec.parseObject(raw);
                } catch (IllegalArgumentException ignored) {
                    // Non-JSON error body
                }
            }

            if (response.statusCode() == 401) {
                throw new LorikeetApiException("Authentication failed: " + firstNonBlank(
                        extractErrorMessage(parsed), "invalid or missing API key"));
            }
            if (response.statusCode() != 200) {
                throw new LorikeetApiException(firstNonBlank(
                        extractErrorMessage(parsed),
                        "HTTP " + response.statusCode() + " from Lory code review"));
            }
            if (parsed == null) {
                throw new LorikeetApiException("Invalid JSON response from Lory code review");
            }
            if (parsed.get("error") != null && !JsonCodec.asString(parsed.get("error")).isBlank()) {
                throw new LorikeetApiException(firstNonBlank(
                        extractErrorMessage(parsed), JsonCodec.asString(parsed.get("error"))));
            }

            Object findingsObj = parsed.get("findings");
            if (!(findingsObj instanceof List<?> rawFindings)) {
                return List.of();
            }

            List<Finding> results = new ArrayList<>(rawFindings.size());
            for (Object item : rawFindings) {
                if (item instanceof Map<?, ?> map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> row = (Map<String, Object>) map;
                    results.add(Finding.fromMap(row));
                }
            }
            return results;
        } catch (IOException e) {
            throw new LorikeetApiException("Connection failed: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LorikeetApiException("Request interrupted");
        }
    }

    /**
     * Convenience overload that submits HTTP traffic to Lory AI review and
     * returns normalized finding maps.
     *
     * @param targetUrl   the target URL being analyzed
     * @param httpTraffic formatted HTTP request and response
     * @return list of finding maps discovered by Lory AI
     */
    public List<Map<String, String>> scanWithLory(String targetUrl, String httpTraffic) {
        List<Finding> findings = scanWithLory(targetUrl, "http", httpTraffic);
        List<Map<String, String>> results = new ArrayList<>(findings.size());
        int idx = 1;
        for (Finding f : findings) {
            Map<String, String> row = f.toMap();
            if (row.getOrDefault("id", "").isBlank()) {
                row.put("id", "LORY-AI-" + idx);
            }
            if (row.getOrDefault("affected_asset", "").isBlank() && targetUrl != null) {
                row.put("affected_asset", targetUrl);
            }
            if (row.getOrDefault("status", "").isBlank()) {
                row.put("status", "ai_scan");
            }
            results.add(row);
            idx++;
        }
        return results;
    }

    /**
     * Formats an HTTP request and optional response into a single text payload
     * truncated to {@link #MAX_SCAN_TRAFFIC_LENGTH} (48 KB).
     */
    public static String formatHttpTraffic(String rawRequest, String rawResponse) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== REQUEST ===\n");
        sb.append(rawRequest != null ? rawRequest : "");
        if (rawResponse != null && !rawResponse.isBlank()) {
            sb.append("\n\n=== RESPONSE ===\n");
            sb.append(rawResponse);
        }
        String combined = sb.toString();
        if (combined.length() <= MAX_SCAN_TRAFFIC_LENGTH) {
            return combined;
        }
        String suffix = "\n... (truncated to 48 KB)";
        int keep = Math.max(0, MAX_SCAN_TRAFFIC_LENGTH - suffix.length());
        return combined.substring(0, keep) + suffix;
    }

    /**
     * Requests a retest of a finding believed to be fixed (retest.request).
     * Does not mutate the finding itself.
     *
     * @param findingId the PTaaS finding id
     * @param note      optional context for the tester
     */
    public Map<String, String> requestRetest(int findingId, String note) {
        return requestRetest(String.valueOf(findingId), note);
    }

    /**
     * Requests a retest of a finding believed to be fixed (retest.request).
     * Accepts a hyphenated ref (e.g. {@code engagement-1851} -> {@code finding_id=1851, finding_type="lory"};
     * {@code pentest-42} -> {@code finding_id=42, finding_type="pentest"}) or a plain integer id
     * (defaulting to {@code finding_type="pentest"}).
     *
     * @param refOrId the finding ref or numeric id
     * @param note    optional context for the tester
     */
    public Map<String, String> requestRetest(String refOrId, String note) {
        RetestTarget target = parseRetestRef(refOrId);
        Map<String, Object> args = new LinkedHashMap<>();
        args.put("finding_id", target.findingId());
        args.put("finding_type", target.findingType());
        if (note != null && !note.isBlank()) {
            args.put("note", note);
        }
        String[] fields = {"already_open", "request_id", "status", "finding_id", "finding_title", "message"};
        return callToolForObject("retest.request", args, fields);
    }

    /**
     * Parses a finding ref or numeric ID into a {@link RetestTarget} for {@code retest.request}.
     *
     * @param refOrId hyphenated ref (e.g. {@code engagement-1851}, {@code pentest-42}) or plain integer
     * @return parsed {@link RetestTarget}
     * @throws LorikeetApiException if the ref or ID is blank or malformed
     */
    public static RetestTarget parseRetestRef(String refOrId) {
        if (refOrId == null || refOrId.isBlank()) {
            throw new LorikeetApiException("Finding reference/ID must not be blank");
        }
        String trimmed = refOrId.trim();
        if (isNumeric(trimmed)) {
            try {
                return new RetestTarget(Integer.parseInt(trimmed), "pentest");
            } catch (NumberFormatException e) {
                throw new LorikeetApiException("Invalid finding ID: " + refOrId);
            }
        }
        int dashIdx = trimmed.indexOf('-');
        if (dashIdx > 0 && dashIdx < trimmed.length() - 1) {
            String prefix = trimmed.substring(0, dashIdx).trim().toLowerCase(Locale.ROOT);
            String numPart = trimmed.substring(dashIdx + 1).trim();
            if (isNumeric(numPart)) {
                String findingType = switch (prefix) {
                    case "engagement", "lory" -> "lory";
                    case "pentest" -> "pentest";
                    default -> prefix;
                };
                try {
                    return new RetestTarget(Integer.parseInt(numPart), findingType);
                } catch (NumberFormatException e) {
                    throw new LorikeetApiException("Invalid finding ID in reference: " + refOrId);
                }
            }
        }
        throw new LorikeetApiException("Invalid finding reference/ID: " + refOrId);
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

    private static final Set<String> STATIC_EXTENSIONS = Set.of(
            ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
            ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp", ".pdf"
    );

    private static final Set<MimeType> BINARY_MIME_TYPES = Set.of(
            MimeType.IMAGE_UNKNOWN,
            MimeType.IMAGE_JPEG,
            MimeType.IMAGE_GIF,
            MimeType.IMAGE_PNG,
            MimeType.IMAGE_BMP,
            MimeType.IMAGE_TIFF,
            MimeType.IMAGE_SVG_XML,
            MimeType.SOUND,
            MimeType.VIDEO,
            MimeType.APPLICATION_FLASH,
            MimeType.FONT_WOFF,
            MimeType.FONT_WOFF2
    );

    /**
     * Returns {@code true} if the URL or response represents a static asset,
     * binary/non-text MIME type, or empty-body 204/304 response.
     */
    public static boolean isStaticOrBinaryAsset(
            String url,
            burp.api.montoya.http.message.responses.HttpResponse resp) {
        if (url != null && !url.isBlank()) {
            String base = normalizeUrlWithoutQuery(url).toLowerCase(Locale.ROOT);
            for (String ext : STATIC_EXTENSIONS) {
                if (base.endsWith(ext)) {
                    return true;
                }
            }
        }
        if (resp == null) {
            return false;
        }
        short status = resp.statusCode();
        if (status == 204 || status == 304) {
            return true;
        }
        MimeType stated = resp.statedMimeType();
        MimeType inferred = resp.inferredMimeType();
        if ((stated != null && BINARY_MIME_TYPES.contains(stated))
                || (inferred != null && BINARY_MIME_TYPES.contains(inferred))) {
            return true;
        }
        String contentType = resp.headerValue("Content-Type");
        if (contentType != null) {
            String ct = contentType.trim().toLowerCase(Locale.ROOT);
            if (ct.startsWith("image/")
                    || ct.startsWith("font/")
                    || ct.startsWith("audio/")
                    || ct.startsWith("video/")
                    || ct.startsWith("application/octet-stream")
                    || ct.startsWith("application/pdf")
                    || ct.startsWith("application/font-")
                    || ct.startsWith("application/x-font-")) {
                return true;
            }
        }
        return false;
    }

    /**
     * Strips query string and fragment from a URL for issue deduplication and extension checks.
     */
    public static String normalizeUrlWithoutQuery(String url) {
        if (url == null) {
            return "";
        }
        String trimmed = url.trim();
        int qIdx = trimmed.indexOf('?');
        int hashIdx = trimmed.indexOf('#');
        int cut = -1;
        if (qIdx >= 0 && hashIdx >= 0) {
            cut = Math.min(qIdx, hashIdx);
        } else if (qIdx >= 0) {
            cut = qIdx;
        } else if (hashIdx >= 0) {
            cut = hashIdx;
        }
        return cut >= 0 ? trimmed.substring(0, cut) : trimmed;
    }

    /**
     * Adds an {@link AuditIssue} to Burp's SiteMap only if no existing issue
     * has the same name and normalized URL (ignoring query parameters).
     */
    public static void addAuditIssueIfAbsent(MontoyaApi api, AuditIssue issue) {
        if (api == null || issue == null) {
            return;
        }
        String targetName = issue.name() != null ? issue.name() : "";
        String targetUrl = normalizeUrlWithoutQuery(issue.baseUrl());
        List<AuditIssue> existingIssues = api.siteMap().issues();
        if (existingIssues != null) {
            for (AuditIssue existing : existingIssues) {
                if (existing == null) {
                    continue;
                }
                String existingName = existing.name() != null ? existing.name() : "";
                String existingUrl = normalizeUrlWithoutQuery(existing.baseUrl());
                if (Objects.equals(targetName, existingName) && Objects.equals(targetUrl, existingUrl)) {
                    return;
                }
            }
        }
        api.siteMap().add(issue);
    }

    public static String normalizeStore(String store) {
        if (store == null || store.isBlank()) {
            return "";
        }
        return switch (store.trim().toLowerCase(Locale.ROOT)) {
            case "all", "all stores", "all projects" -> "all";
            case "lory", "lory engagements", "engagement" -> "engagement";
            case "pentest" -> "pentest";
            case "incident", "incidents" -> "incident";
            default -> store.trim().toLowerCase(Locale.ROOT);
        };
    }

    private static int parseIntOrZero(String s) {
        if (s == null || s.isBlank()) {
            return 0;
        }
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static boolean isNumeric(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (!Character.isDigit(value.charAt(i))) {
                return false;
            }
        }
        return true;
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
            for (String key : new String[]{"data", "findings", "assets", "results", "items", "engagements"}) {
                Object candidate = map.get(key);
                if (candidate instanceof List<?> list) {
                    rawList = list;
                    break;
                }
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
     * Parsed finding ID and type for {@code retest.request}.
     */
    public record RetestTarget(int findingId, String findingType) {
    }

    /**
     * Structured representation of a Lorikeet PTaaS finding.
     */
    public static final class Finding {
        private final String id;
        private final String ref;
        private final String store;
        private final String projectId;
        private final String title;
        private final String description;
        private final String attackScenario;
        private final String remediation;
        private final String notes;
        private final String category;
        private final String severity;
        private final String confidence;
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
            this(id, "", "", projectId, title, description, attackScenario, remediation,
                    notes, category, severity, "", status, affectedAsset, cweId, cvssScore,
                    evidence, discoveredAt, resolvedAt);
        }

        public Finding(
                String id,
                String ref,
                String store,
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
            this(id, ref, store, projectId, title, description, attackScenario, remediation,
                    notes, category, severity, "", status, affectedAsset, cweId, cvssScore,
                    evidence, discoveredAt, resolvedAt);
        }

        public Finding(
                String id,
                String ref,
                String store,
                String projectId,
                String title,
                String description,
                String attackScenario,
                String remediation,
                String notes,
                String category,
                String severity,
                String confidence,
                String status,
                String affectedAsset,
                String cweId,
                String cvssScore,
                String evidence,
                String discoveredAt,
                String resolvedAt) {
            this.id = nonNull(id);
            this.ref = nonNull(ref);
            this.store = nonNull(store);
            this.projectId = nonNull(projectId);
            this.title = nonNull(title);
            this.description = nonNull(description);
            this.attackScenario = nonNull(attackScenario);
            this.remediation = nonNull(remediation);
            this.notes = nonNull(notes);
            this.category = nonNull(category);
            this.severity = nonNull(severity);
            this.confidence = nonNull(confidence);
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
                return new Finding("", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "");
            }
            String ref = JsonCodec.asString(map.get("ref"));
            String id = firstNonBlank(ref, JsonCodec.asString(map.get("id")));
            String store = JsonCodec.asString(map.get("store"));
            if (store.isBlank() && ref.contains(":")) {
                store = ref.substring(0, ref.indexOf(':'));
            }
            String affectedAsset = firstNonBlank(
                    JsonCodec.asString(map.get("affected_asset")),
                    firstNonBlank(JsonCodec.asString(map.get("target")), JsonCodec.asString(map.get("filename")))
            );
            String description = firstNonBlank(
                    JsonCodec.asString(map.get("description")),
                    JsonCodec.asString(map.get("detail"))
            );
            String remediation = firstNonBlank(
                    JsonCodec.asString(map.get("remediation")),
                    firstNonBlank(
                            JsonCodec.asString(map.get("recommendation")),
                            firstNonBlank(JsonCodec.asString(map.get("fix")), JsonCodec.asString(map.get("fix_note")))
                    )
            );
            return new Finding(
                    id,
                    ref,
                    store,
                    JsonCodec.asString(map.get("project_id")),
                    JsonCodec.asString(map.get("title")),
                    description,
                    JsonCodec.asString(map.get("attack_scenario")),
                    remediation,
                    JsonCodec.asString(map.get("notes")),
                    JsonCodec.asString(map.get("category")),
                    JsonCodec.asString(map.get("severity")),
                    JsonCodec.asString(map.get("confidence")),
                    JsonCodec.asString(map.get("status")),
                    affectedAsset,
                    firstNonBlank(JsonCodec.asString(map.get("cwe_id")), JsonCodec.asString(map.get("cwe"))),
                    JsonCodec.asString(map.get("cvss_score")),
                    firstNonBlank(JsonCodec.asString(map.get("evidence")), JsonCodec.asString(map.get("snippet"))),
                    JsonCodec.asString(map.get("discovered_at")),
                    JsonCodec.asString(map.get("resolved_at"))
            );
        }

        /** Converts this finding into a string map suitable for table rows and detail views. */
        public Map<String, String> toMap() {
            Map<String, String> map = new LinkedHashMap<>();
            map.put("id", id);
            map.put("ref", ref);
            map.put("store", store);
            map.put("project_id", projectId);
            map.put("title", title);
            map.put("description", description);
            map.put("attack_scenario", attackScenario);
            map.put("remediation", remediation);
            map.put("notes", notes);
            map.put("category", category);
            map.put("severity", severity);
            map.put("confidence", confidence);
            map.put("status", status);
            map.put("affected_asset", affectedAsset);
            map.put("cwe_id", cweId);
            map.put("cvss_score", cvssScore);
            map.put("evidence", evidence);
            map.put("discovered_at", discoveredAt);
            map.put("resolved_at", resolvedAt);
            return map;
        }

        public String getId() { return id; }
        public String getRef() { return ref; }
        public String getStore() { return store; }
        public String getProjectId() { return projectId; }
        public String getTitle() { return title; }
        public String getDescription() { return description; }
        public String getAttackScenario() { return attackScenario; }
        public String getRemediation() { return remediation; }
        public String getNotes() { return notes; }
        public String getCategory() { return category; }
        public String getSeverity() { return severity; }
        public String getConfidence() { return confidence; }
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
