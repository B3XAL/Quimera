package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.model.Severity;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SourceMapAnalyzerTest {
    private static final String EMBEDDED_MAP = """
            {"version":3,"sources":["src/app.ts","src/other.ts"],"mappings":"AAAA",
            "sourcesContent":["const x = 1;",null]}
            """;
    private final HeaderAnalysisEngine engine =
            new HeaderAnalysisEngine(new RuleStore(null), new QuimeraSettings());

    @Test
    void confirmsAccessibleMapWithEmbeddedSources() {
        var findings = engine.analyze("https://example.test/assets/app.js.map", Map.of(), Map.of(), 200,
                "{\"version\":3,\"sources\":[\"webpack:///src/app.ts\"],\"sourcesContent\":[\"const x = 1;\"],\"mappings\":\"AAAA\"}", "GET")
                .findings;

        assertTrue(findings.stream().anyMatch(f ->
                f.issueName.equals("Public source map exposes embedded source content")
                        && f.confidence == com.b3xal.headeranalyzer.model.Confidence.CERTAIN));
    }

    @Test
    void reportsMapWithoutEmbeddedSourceAtLowerSeverity() {
        var findings = engine.analyze("https://example.test/assets/app.js.map?build=7", Map.of(), Map.of(), 200,
                "{\"version\":3,\"sources\":[\"src/app.ts\"],\"mappings\":\"AAAA\"}", "GET")
                .findings;

        assertTrue(findings.stream().anyMatch(f ->
                f.issueName.equals("Public source map accessible")
                        && f.severity == com.b3xal.headeranalyzer.model.Severity.LOW));
    }

    @Test
    void ignoresOpaqueEtagAndInvalidMapLookingResponses() {
        var etagOnly = engine.analyze("https://example.test/assets/photo.jpg", Map.of("ETag", "app.js.map"),
                Map.of(), 200, "jpeg body", "GET").findings;
        var invalidMap = engine.analyze("https://example.test/assets/app.js.map", Map.of(), Map.of(), 200,
                "{\"version\":3,\"sources\":[\"src/app.ts\"]}", "GET").findings;

        assertEquals(0, etagOnly.stream().filter(f -> f.headerName.equals("(source map response)")).count());
        assertEquals(0, invalidMap.stream().filter(f -> f.headerName.equals("(source map response)")).count());
    }

    @Test
    void ignoresNonSuccessfulMapResponse() {
        var findings = engine.analyze("https://example.test/assets/app.js.map", Map.of(), Map.of(), 404,
                "{\"version\":3,\"sources\":[\"src/app.ts\"],\"mappings\":\"AAAA\"}", "GET").findings;

        assertTrue(findings.stream().noneMatch(f -> f.headerName.equals("(source map response)")));
    }

    @Test
    void reportsEmbeddedSourceOnBothNormalAndFilteredAssetPaths() {
        String script = "console.log(1);\r\n//# sourceMappingURL=" + dataUrl(EMBEDDED_MAP) + "\r\n";
        var headers = Map.of("Content-Type", "application/javascript; charset=utf-8");
        var normal = engine.analyze("https://example.test/app.js", headers, Map.of(), 200, script, "GET");
        var filtered = engine.analyzeResponseHeaders("https://example.test/app.js", headers, Map.of(), 200, script, "GET");
        for (var result : List.of(normal, filtered)) {
            var matches = result.findings.stream().filter(f -> f.headerName.equals("(inline source map)")).toList();
            assertEquals(1, matches.size());
            assertEquals("sourceMappingURL", matches.getFirst().headerValue);
            assertEquals(Severity.LOW, matches.getFirst().severity);
            assertTrue(matches.getFirst().evidence.contains("1 embedded source file."));
            assertTrue(matches.getFirst().evidence.contains("src/app.ts"));
            assertFalse(matches.getFirst().evidence.contains("src/other.ts"));
        }
    }

    @Test
    void detectsInlineCssMapAndNegotiatesOutPartialAndNonExecutableBodies() {
        String css = "body { color: red; }/*# sourceMappingURL=" + dataUrl(EMBEDDED_MAP) + " */";
        assertEquals(1, SourceMapAnalyzer.analyzeAnnotation("text/css", 200, css, true).size());
        assertEquals(1, SourceMapAnalyzer.analyzeAnnotation("text/javascript", 200,
                "console.log(1);/*# sourceMappingURL=" + dataUrl(EMBEDDED_MAP) + " */", true).size());
        assertAll(
                () -> assertTrue(SourceMapAnalyzer.analyzeAnnotation("text/css", 206, css, true).isEmpty()),
                () -> assertTrue(SourceMapAnalyzer.analyzeAnnotation("text/css", 404, css, true).isEmpty()),
                () -> assertTrue(SourceMapAnalyzer.analyzeAnnotation("image/jpeg", 200, css, true).isEmpty()),
                () -> assertTrue(SourceMapAnalyzer.analyzeAnnotation("application/json", 200, css, true).isEmpty()));
    }

    @Test
    void ignoresReferencesStringsMalformedMapsAndMapsWithoutSourceText() {
        var candidates = List.of(
                "const example = '//# sourceMappingURL=" + dataUrl(EMBEDDED_MAP) + "';",
                "//# sourceMappingURL=" + dataUrl(EMBEDDED_MAP) + "\nconsole.log(1);",
                "//# sourceMappingURL=javascript:example.map",
                "//# sourceMappingURL=data:application/json;base64,A",
                "//# sourceMappingURL=" + dataUrl(EMBEDDED_MAP.replace("\"version\":3", "\"version\":3.9")),
                "//# sourceMappingURL=" + dataUrl("{\"version\":3,\"sources\":[\"src/app.js\"],\"mappings\":\"\"}"),
                "//# sourceMappingURL=" + dataUrl(EMBEDDED_MAP.replace("\"src/app.ts\",\"src/other.ts\"", "\"src/app.ts\"")),
                "//# sourceMappingURL=" + dataUrl("[".repeat(10_000) + "]".repeat(10_000)),
                "//# sourceMappingURL=data:application/json;base64," + "A".repeat(700_100));
        for (String candidate : candidates) {
            assertTrue(SourceMapAnalyzer.analyzeAnnotation("text/javascript", 200, candidate, true).isEmpty());
        }
    }

    @Test
    void reportsOnlyAnInformationalReferenceAndDoesNotDuplicateSourceMapHeaders() {
        String script = "console.log(1);\n//# sourceMappingURL=app.js.map?build=3";
        var headers = Map.of("Content-Type", "application/javascript");
        var result = engine.analyze("https://example.test/app.js", headers, Map.of(), 200, script, "GET");
        var reference = result.findings.stream().filter(f -> f.issueName.equals("Source map referenced by asset"))
                .findFirst().orElseThrow();
        assertEquals(Severity.INFORMATION, reference.severity);
        assertEquals("app.js.map?build=3", reference.headerValue);
        var withHeader = engine.analyze("https://example.test/app.js",
                Map.of("Content-Type", "application/javascript", "SourceMap", "app.js.map"),
                Map.of(), 200, script, "GET");
        assertTrue(withHeader.findings.stream().noneMatch(f -> f.issueName.equals(reference.issueName)));
    }

    @Test
    void acceptsPercentEncodedJsonAndRejectsBrokenEscapes() {
        String encoded = URLEncoder.encode(EMBEDDED_MAP, StandardCharsets.UTF_8).replace("+", "%20");
        String prefix = "//# sourceMappingURL=data:application/json,";
        assertEquals(1, SourceMapAnalyzer.analyzeAnnotation("text/javascript", 200, prefix + encoded, true).size());
        assertTrue(SourceMapAnalyzer.analyzeAnnotation("text/javascript", 200, prefix + encoded + "%", true).isEmpty());
    }

    private static String dataUrl(String json) {
        return "data:application/json;charset=utf-8;base64,"
                + Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }
}
