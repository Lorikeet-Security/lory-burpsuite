package com.lorikeet.burp;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Exports {@link LorikeetAPI.Finding} records to SARIF v2.1.0 JSON.
 */
public final class SarifExporter {

    public static final String SARIF_SCHEMA =
            "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";
    public static final String SARIF_VERSION = "2.1.0";

    private SarifExporter() {
    }

    /**
     * Serializes the given findings as a SARIF v2.1.0 JSON document.
     *
     * @param findings list of findings (may be null or empty)
     * @return SARIF v2.1.0 JSON string
     */
    public static String export(List<LorikeetAPI.Finding> findings) {
        return JsonCodec.stringify(buildSarif(findings));
    }

    /**
     * Convenience overload exporting table row maps as SARIF v2.1.0 JSON.
     */
    public static String toSarif(List<Map<String, String>> rows) {
        List<LorikeetAPI.Finding> converted = new ArrayList<>();
        if (rows != null) {
            for (Map<String, String> row : rows) {
                if (row != null) {
                    converted.add(LorikeetAPI.Finding.fromMap(row));
                }
            }
        }
        return export(converted);
    }

    /**
     * Serializes table row maps as pretty-printed JSON.
     */
    public static String toJson(List<Map<String, String>> rows) {
        return JsonCodec.stringify(rows != null ? rows : List.of());
    }

    /**
     * Builds the SARIF v2.1.0 object model for the given findings.
     */
    public static Map<String, Object> buildSarif(List<LorikeetAPI.Finding> findings) {
        List<LorikeetAPI.Finding> safeFindings = findings != null ? findings : List.of();

        Map<String, Integer> ruleIndexById = new LinkedHashMap<>();
        List<Map<String, Object>> rules = new ArrayList<>();
        List<Map<String, Object>> results = new ArrayList<>(safeFindings.size());

        for (LorikeetAPI.Finding finding : safeFindings) {
            if (finding == null) {
                continue;
            }
            String ruleId = deriveRuleId(finding);
            Integer ruleIndex = ruleIndexById.get(ruleId);
            if (ruleIndex == null) {
                ruleIndex = rules.size();
                ruleIndexById.put(ruleId, ruleIndex);
                rules.add(buildRule(ruleId, finding));
            }
            results.add(buildResult(ruleId, ruleIndex, finding));
        }

        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", LorikeetExtension.EXTENSION_NAME);
        driver.put("version", LorikeetExtension.VERSION);
        driver.put("informationUri", "https://lorikeetsecurity.com");
        driver.put("rules", rules);

        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("driver", driver);

        Map<String, Object> run = new LinkedHashMap<>();
        run.put("tool", tool);
        run.put("results", results);

        Map<String, Object> sarif = new LinkedHashMap<>();
        sarif.put("$schema", SARIF_SCHEMA);
        sarif.put("version", SARIF_VERSION);
        sarif.put("runs", List.of(run));
        return sarif;
    }

    /**
     * Maps Lorikeet severity strings to SARIF v2.1.0 result levels.
     */
    public static String mapSeverityToLevel(String severity) {
        if (severity == null) {
            return "note";
        }
        return switch (severity.trim().toLowerCase(Locale.ROOT)) {
            case "critical", "high" -> "error";
            case "medium" -> "warning";
            case "low", "info", "informational" -> "note";
            default -> "note";
        };
    }

    private static Map<String, Object> buildRule(String ruleId, LorikeetAPI.Finding finding) {
        Map<String, Object> rule = new LinkedHashMap<>();
        rule.put("id", ruleId);

        String name = !finding.getCategory().isBlank()
                ? finding.getCategory()
                : (!finding.getTitle().isBlank() ? finding.getTitle() : ruleId);
        rule.put("name", name);

        String shortDesc = !finding.getTitle().isBlank() ? finding.getTitle() : name;
        rule.put("shortDescription", Map.of("text", shortDesc));

        if (!finding.getDescription().isBlank()) {
            rule.put("fullDescription", Map.of("text", finding.getDescription()));
        }
        if (!finding.getRemediation().isBlank()) {
            rule.put("help", Map.of("text", finding.getRemediation()));
        }

        rule.put("defaultConfiguration", Map.of("level", mapSeverityToLevel(finding.getSeverity())));

        Map<String, Object> props = new LinkedHashMap<>();
        List<String> tags = new ArrayList<>();
        tags.add("security");
        String cwe = normalizeCwe(finding.getCweId());
        if (!cwe.isBlank()) {
            tags.add(cwe);
            props.put("cwe", cwe);
        }
        if (!finding.getCategory().isBlank()) {
            props.put("category", finding.getCategory());
        }
        props.put("tags", tags);
        rule.put("properties", props);

        return rule;
    }

    private static Map<String, Object> buildResult(String ruleId, int ruleIndex, LorikeetAPI.Finding finding) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ruleId", ruleId);
        result.put("ruleIndex", ruleIndex);
        result.put("level", mapSeverityToLevel(finding.getSeverity()));

        StringBuilder msg = new StringBuilder();
        if (!finding.getTitle().isBlank()) {
            msg.append(finding.getTitle());
        } else {
            msg.append(ruleId);
        }
        if (!finding.getDescription().isBlank()) {
            msg.append("\n\n").append(finding.getDescription());
        }
        result.put("message", Map.of("text", msg.toString()));

        if (!finding.getAffectedAsset().isBlank()) {
            Map<String, Object> artifactLocation = Map.of("uri", finding.getAffectedAsset());
            Map<String, Object> physicalLocation = Map.of("artifactLocation", artifactLocation);
            result.put("locations", List.of(Map.of("physicalLocation", physicalLocation)));
        }

        Map<String, Object> props = new LinkedHashMap<>();
        putIfNotBlank(props, "finding_id", finding.getId());
        putIfNotBlank(props, "status", finding.getStatus());
        putIfNotBlank(props, "severity", finding.getSeverity());
        putIfNotBlank(props, "cwe_id", normalizeCwe(finding.getCweId()));
        putIfNotBlank(props, "cvss_score", finding.getCvssScore());
        putIfNotBlank(props, "category", finding.getCategory());
        putIfNotBlank(props, "discovered_at", finding.getDiscoveredAt());
        if (!props.isEmpty()) {
            result.put("properties", props);
        }

        return result;
    }

    private static String deriveRuleId(LorikeetAPI.Finding finding) {
        String cwe = normalizeCwe(finding.getCweId());
        if (!cwe.isBlank()) {
            return cwe;
        }
        if (!finding.getCategory().isBlank()) {
            return "lorikeet/" + slugify(finding.getCategory());
        }
        if (!finding.getTitle().isBlank()) {
            return "lorikeet/" + slugify(finding.getTitle());
        }
        if (!finding.getId().isBlank()) {
            return "lorikeet/finding-" + finding.getId().trim();
        }
        return "lorikeet/finding";
    }

    private static String normalizeCwe(String rawCwe) {
        if (rawCwe == null || rawCwe.isBlank()) {
            return "";
        }
        String trimmed = rawCwe.trim().toUpperCase(Locale.ROOT);
        if (trimmed.chars().allMatch(Character::isDigit)) {
            return "CWE-" + trimmed;
        }
        return trimmed;
    }

    private static String slugify(String input) {
        String lower = input.trim().toLowerCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder(lower.length());
        boolean lastDash = false;
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
                sb.append(c);
                lastDash = false;
            } else if (!lastDash && sb.length() > 0) {
                sb.append('-');
                lastDash = true;
            }
        }
        int len = sb.length();
        if (len > 0 && sb.charAt(len - 1) == '-') {
            sb.setLength(len - 1);
        }
        return sb.length() > 0 ? sb.toString() : "finding";
    }

    private static void putIfNotBlank(Map<String, Object> map, String key, String value) {
        if (value != null && !value.isBlank()) {
            map.put(key, value);
        }
    }
}
