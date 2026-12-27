package com.lorikeet.burp;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link JsonCodec}, {@link SarifExporter}, and URL
 * validation/parsing in {@link LorikeetAPI}.
 */
class LorikeetBurpTest {

    // ---------------------------------------------------------------
    // JsonCodec tests
    // ---------------------------------------------------------------

    @Test
    void jsonCodecParsesAndStringifiesNestedStructures() {
        String input = "{\"jsonrpc\":\"2.0\",\"id\":42,\"result\":{\"pong\":true,\"items\":[1,\"two\",null,false]}}";
        Map<String, Object> obj = JsonCodec.parseObject(input);
        assertEquals("2.0", obj.get("jsonrpc"));
        assertEquals(42, obj.get("id"));

        @SuppressWarnings("unchecked")
        Map<String, Object> result = (Map<String, Object>) obj.get("result");
        assertEquals(Boolean.TRUE, result.get("pong"));

        @SuppressWarnings("unchecked")
        List<Object> items = (List<Object>) result.get("items");
        assertEquals(4, items.size());
        assertEquals(1, items.get(0));
        assertEquals("two", items.get(1));
        assertNull(items.get(2));
        assertEquals(Boolean.FALSE, items.get(3));

        String serialized = JsonCodec.stringify(obj);
        Map<String, Object> roundTrip = JsonCodec.parseObject(serialized);
        assertEquals(obj, roundTrip);
    }

    @Test
    void jsonCodecHandlesEscapesAndUnicode() {
        String input = "{\"msg\":\"line1\\nline2\\t\\\"quoted\\\" \\u0041\"}";
        Map<String, Object> obj = JsonCodec.parseObject(input);
        assertEquals("line1\nline2\t\"quoted\" A", obj.get("msg"));
        assertEquals("", JsonCodec.asString(null));
    }

    @Test
    void jsonCodecRejectsMalformedJson() {
        assertThrows(IllegalArgumentException.class, () -> JsonCodec.parse(""));
        assertThrows(IllegalArgumentException.class, () -> JsonCodec.parse("{\"unterminated\": "));
        assertThrows(IllegalArgumentException.class, () -> JsonCodec.parseObject("[1, 2, 3]"));
    }

    // ---------------------------------------------------------------
    // SarifExporter tests
    // ---------------------------------------------------------------

    @Test
    void sarifExporterProducesValidSarif210() {
        Map<String, String> f1 = new LinkedHashMap<>();
        f1.put("id", "101");
        f1.put("title", "CORS \"Wildcard\" & Credentials");
        f1.put("severity", "high");
        f1.put("status", "open");
        f1.put("affected_asset", "https://example.com/api/user");
        f1.put("cwe_id", "CWE-942");
        f1.put("category", "CORS");

        Map<String, String> f2 = new LinkedHashMap<>();
        f2.put("id", "102");
        f2.put("title", "Missing HSTS");
        f2.put("severity", "low");
        f2.put("status", "passive");
        f2.put("affected_asset", "https://example.com/");

        String sarif = SarifExporter.toSarif(List.of(f1, f2));
        Map<String, Object> parsed = JsonCodec.parseObject(sarif);
        assertEquals("2.1.0", parsed.get("version"));

        @SuppressWarnings("unchecked")
        List<Object> runs = (List<Object>) parsed.get("runs");
        assertEquals(1, runs.size());

        @SuppressWarnings("unchecked")
        Map<String, Object> run = (Map<String, Object>) runs.get(0);
        @SuppressWarnings("unchecked")
        List<Object> results = (List<Object>) run.get("results");
        assertEquals(2, results.size());

        @SuppressWarnings("unchecked")
        Map<String, Object> r1 = (Map<String, Object>) results.get(0);
        assertEquals("CWE-942", r1.get("ruleId"));
        assertEquals("error", r1.get("level"));

        @SuppressWarnings("unchecked")
        Map<String, Object> r2 = (Map<String, Object>) results.get(1);
        assertEquals("lorikeet/missing-hsts", r2.get("ruleId"));
        assertEquals("note", r2.get("level"));
    }

    @Test
    void sarifExporterToJsonRoundTrips() {
        Map<String, String> f = Map.of("id", "1", "title", "Test Finding", "severity", "medium");
        String json = SarifExporter.toJson(List.of(f));
        Object parsed = JsonCodec.parse(json);
        assertTrue(parsed instanceof List<?>);
        assertEquals(1, ((List<?>) parsed).size());
    }

    // ---------------------------------------------------------------
    // URL validation & parsing tests
    // ---------------------------------------------------------------

    @Test
    void parseHostPortHandlesSchemesPortsAndIpv6() {
        LorikeetAPI.HostPort httpsDefault = LorikeetAPI.parseHostPort("https://app.example.com/v1/users");
        assertEquals("app.example.com", httpsDefault.host());
        assertEquals(443, httpsDefault.port());
        assertTrue(httpsDefault.https());

        LorikeetAPI.HostPort httpCustom = LorikeetAPI.parseHostPort("http://localhost:8080/login");
        assertEquals("localhost", httpCustom.host());
        assertEquals(8080, httpCustom.port());
        assertFalse(httpCustom.https());

        LorikeetAPI.HostPort bare = LorikeetAPI.parseHostPort("api.example.com:8443/health");
        assertEquals("api.example.com", bare.host());
        assertEquals(8443, bare.port());
        assertTrue(bare.https());

        LorikeetAPI.HostPort ipv6 = LorikeetAPI.parseHostPort("https://[::1]:9443/test");
        assertEquals("[::1]", ipv6.host());
        assertEquals(9443, ipv6.port());
        assertTrue(ipv6.https());
    }

    @Test
    void parseHostPortRejectsBlankAndMissingHost() {
        assertThrows(LorikeetAPI.LorikeetApiException.class, () -> LorikeetAPI.parseHostPort(null));
        assertThrows(LorikeetAPI.LorikeetApiException.class, () -> LorikeetAPI.parseHostPort("   "));
        assertThrows(LorikeetAPI.LorikeetApiException.class, () -> LorikeetAPI.parseHostPort("https:///path"));
    }

    @Test
    void validateBaseUrlEnforcesHttpsExceptLoopback() {
        assertEquals("https://lorikeetsecurity.com",
                LorikeetAPI.validateBaseUrl("https://lorikeetsecurity.com/"));
        assertEquals("http://localhost:8000",
                LorikeetAPI.validateBaseUrl("http://localhost:8000/"));
        assertEquals("http://127.0.0.1:8000",
                LorikeetAPI.validateBaseUrl("http://127.0.0.1:8000"));
        assertEquals("http://[::1]:8000",
                LorikeetAPI.validateBaseUrl("http://[::1]:8000"));

        assertThrows(LorikeetAPI.LorikeetApiException.class,
                () -> LorikeetAPI.validateBaseUrl("http://example.com"));
        assertThrows(LorikeetAPI.LorikeetApiException.class,
                () -> LorikeetAPI.validateBaseUrl("ftp://example.com"));
        assertThrows(LorikeetAPI.LorikeetApiException.class,
                () -> LorikeetAPI.validateBaseUrl(""));
    }
}
