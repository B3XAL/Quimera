package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.config.QuimeraSettings;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CorsOriginConstructionTest {

    @Test
    void downgradeProbeOnlyExistsForHttpsTargets() {
        assertEquals("http://api.example.test",
                ActiveHeaderScanner.httpDowngradeOrigin("https://api.example.test/data"));
        assertNull(ActiveHeaderScanner.httpDowngradeOrigin("http://api.example.test/data"));
    }

    @Test
    void domainBypassVariantsAreSkippedForIpsAndLocalhost() {
        assertTrue(ActiveHeaderScanner.isDomainHost("api.example.test"));
        assertFalse(ActiveHeaderScanner.isDomainHost("127.0.0.1"));
        assertFalse(ActiveHeaderScanner.isDomainHost("::1"));
        assertFalse(ActiveHeaderScanner.isDomainHost("localhost"));
    }

    @Test
    void subdomainAndConcatenationOriginsAreDifferentFromTheTarget() {
        assertEquals("https://random-quimera.api.example.test",
                ActiveHeaderScanner.fakeSubdomainOrigin("api.example.test"));
        assertEquals("https://api.example.testquimera-cors-probe.invalid",
                ActiveHeaderScanner.concatenationBypassOrigin("api.example.test"));
    }

    @Test
    void activeSubdomainProbeUsesOnlyCapturedStrictSameDomainSubdomains() {
        HeaderAnalysisEngine engine = new HeaderAnalysisEngine(new RuleStore(null), new QuimeraSettings());
        engine.analyzeResponseHeaders("https://api.example.test/products", Map.of("Content-Type", "text/html"),
                Map.of(), 200, "<script src=\"//stock.example.test/app.js\"></script>", "GET");
        engine.analyzeResponseHeaders("https://other.example.attacker.test/", Map.of("Content-Type", "text/html"),
                Map.of(), 200, "", "GET");

        assertEquals(List.of("http://stock.example.test"),
                engine.capturedHttpSameDomainSubdomainOrigins("https://api.example.test/account"));
    }

    @Test
    void activeSubdomainProbeDeduplicationIncludesEndpointAndOrigin() {
        String first = ActiveHeaderScanner.capturedHttpSubdomainCorsProbeKey(
                "https://api.example.test/account?user=1", "http://stock.example.test");
        String same = ActiveHeaderScanner.capturedHttpSubdomainCorsProbeKey(
                "https://api.example.test/account?user=1", "http://stock.example.test");
        String otherOrigin = ActiveHeaderScanner.capturedHttpSubdomainCorsProbeKey(
                "https://api.example.test/account?user=1", "http://cdn.example.test");
        assertEquals(first, same);
        assertFalse(first.equals(otherOrigin));
    }
}
