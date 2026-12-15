package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CorsPassiveHeaderValidationTest {
    private static final String ENDPOINT = "https://api.example.test/account";
    private static final String ORIGIN = "http://stock.example.test";
    private static final String ACAO = "Access-Control-Allow-Origin";
    private static final String ACAC = "Access-Control-Allow-Credentials";
    private static final Map<String, String> PERMISSIVE = Map.of(ACAO, ORIGIN, ACAC, "true");
    private final HeaderAnalysisEngine engine = new HeaderAnalysisEngine(new RuleStore(null), new QuimeraSettings());

    @Test
    void duplicateOriginNamesAreRejectedRegardlessOfCase() {
        var request = new LinkedHashMap<>(Map.of("Origin", ORIGIN));
        request.put("origin", ORIGIN);
        assertTrue(observations(PERMISSIVE, request).isEmpty());
    }

    @Test
    void duplicateResponseCorsNamesAreRejectedEvenWithIdenticalValues() {
        for (String name : List.of(ACAO, ACAC)) {
            var response = new LinkedHashMap<>(PERMISSIVE);
            response.put(name.toLowerCase(java.util.Locale.ROOT), response.get(name));
            assertTrue(observations(response, Map.of("Origin", ORIGIN)).isEmpty(), name);
        }
    }

    @Test
    void onlyHttpOptionalWhitespaceIsAllowedAroundCorsValues() {
        var request = Map.of("Origin", "\t" + ORIGIN + " ");
        assertEquals(1, observations(Map.of(ACAO, " " + ORIGIN + "\t", ACAC, "\ttrue "), request).size());
        assertTrue(observations(Map.of(ACAO, ORIGIN + "\n", ACAC, "true"), request).isEmpty());
        assertTrue(observations(Map.of(ACAO, ORIGIN, ACAC, "\rtrue"), request).isEmpty());
    }

    @Test
    void theDestinationHostOverHttpStaysAGenericObservation() {
        String sameHost = "http://api.example.test";
        var matches = observations(Map.of(ACAO, sameHost, ACAC, "true"), Map.of("Origin", sameHost));
        assertEquals(1, matches.size());
        assertTrue(matches.getFirst().issueName.startsWith(HeaderAnalysisEngine.HTTP_CORS_OBSERVATION_PREFIX));

        engine.analyzeResponseHeaders("https://stock.example.test/", Map.of(), Map.of(), 200, "{}", "GET");
        var sibling = observations(PERMISSIVE, Map.of("Origin", ORIGIN));
        assertEquals(1, sibling.size());
        assertTrue(sibling.getFirst().issueName.startsWith(HeaderAnalysisEngine.HTTP_SAME_DOMAIN_CORS_OBSERVATION_PREFIX));
    }

    private List<HeaderFinding> observations(Map<String, String> response, Map<String, String> request) {
        return engine.analyzeResponseHeaders(ENDPOINT, response, request, 200, "{}", "GET").findings.stream()
                .filter(finding -> finding.issueName.startsWith("CORS allows a plaintext HTTP")).toList();
    }
}
