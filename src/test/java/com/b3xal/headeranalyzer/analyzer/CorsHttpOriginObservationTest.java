package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CorsHttpOriginObservationTest {
    private static final String URL = "https://example.test/account";
    private static final String ORIGIN = "http://stock.example.test";
    private final HeaderAnalysisEngine engine = new HeaderAnalysisEngine(new RuleStore(null), new QuimeraSettings());

    @Test
    void credentialPermissionAloneDoesNotIdentifyAnAcceptedOrigin() {
        var result = engine.analyzeResponseHeaders(URL,
                Map.of("Access-Control-Allow-Credentials", "true", "Content-Type", "application/json"),
                Map.of(), 200, "{}", "GET");
        assertTrue(result.findings.stream().noneMatch(
                finding -> finding.issueName.startsWith(HeaderAnalysisEngine.HTTP_CORS_OBSERVATION_PREFIX)));
    }

    @Test
    void observesAcceptedCapturedHttpSubdomainOfTheSameRegistrableDomain() {
        captureStockSubdomain();
        assertTrue(findings(URL, "http://example.test", ORIGIN, "true", "GET").isEmpty());
        var matches = findings(URL, ORIGIN, ORIGIN, "true", "GET");
        assertEquals(1, matches.size());
        assertEquals(Severity.MEDIUM, matches.getFirst().severity);
        assertTrue(matches.getFirst().description.contains("stock.example.test"));
        assertTrue(matches.getFirst().evidence.contains("Request Origin: " + ORIGIN));
        assertTrue(matches.getFirst().evidence.contains("captured request/response URL"));
    }

    @Test
    void requiresAnExactValidPlaintextOriginAndCredentialPermissionOnAnHttpsResponse() {
        captureStockSubdomain();
        assertEquals(1, findings(URL, "http://example.test", "http://example.test", "true", "GET").size());
        assertTrue(findings(URL, ORIGIN, "*", "true", "GET").isEmpty());
        assertTrue(findings(URL, ORIGIN, ORIGIN, "false", "GET").isEmpty());
        assertTrue(findings(URL, ORIGIN, ORIGIN, "true, true", "GET").isEmpty());
        assertTrue(findings(URL, ORIGIN + "/path", ORIGIN + "/path", "true", "GET").isEmpty());
        assertTrue(findings(URL, "https://stock.example.test", "https://stock.example.test", "true", "GET").isEmpty());
        assertTrue(findings("http://example.test/account", ORIGIN, ORIGIN, "true", "GET").isEmpty());
        assertTrue(findings(URL, ORIGIN, ORIGIN, "true", "OPTIONS").isEmpty());
        assertTrue(findings(URL, ORIGIN + ":80", ORIGIN + ":80", "true", "GET").isEmpty());
        assertTrue(findings(URL, "http://STOCK.example.test", "http://STOCK.example.test", "true", "GET").isEmpty());
    }

    @Test
    void aRefererDoesNotEstablishImpactAndAnEmptyBodyDoesNotProduceAFinding() {
        var headers = Map.of("Access-Control-Allow-Origin", ORIGIN,
                "Access-Control-Allow-Credentials", "true", "Content-Type", "application/json");
        var request = Map.of("Origin", ORIGIN, "Referer", "https://stock.example.test/");

        assertTrue(engine.analyzeResponseHeaders(URL, headers, request, 200, "", "GET").findings.stream()
                .noneMatch(f -> f.issueName.startsWith("CORS allows a plaintext HTTP")));
        var observed = engine.analyzeResponseHeaders(URL, headers, request, 200, "{}", "GET").findings.stream()
                .filter(f -> f.issueName.startsWith(HeaderAnalysisEngine.HTTP_SAME_DOMAIN_CORS_OBSERVATION_PREFIX))
                .findFirst().orElseThrow();
        assertEquals(Severity.MEDIUM, observed.severity);
        assertTrue(observed.evidence.contains("request header Referer"));
    }

    @Test
    void trustedInsecureSubdomainLabScenarioBuildsOriginAndFinding() {
        // PortSwigger "CORS with trusted insecure protocols": the stock subdomain is stock.<labId>,
        // a strict subdomain of the main lab host, and /accountDetails reflects its HTTP origin with
        // credentials. The registrable domain collapses to web-security-academy.net, but the stock
        // host is still a strict subdomain of it, so the forced-HTTP origin must be offered.
        String labHost = "0a8a0060044f49e981c7e3cf00800070.web-security-academy.net";
        String stockHost = "stock." + labHost;
        engine.seedSubdomainHost(stockHost, "stock check");

        var origins = engine.capturedHttpSameDomainSubdomainOrigins("https://" + labHost + "/accountDetails");
        assertTrue(origins.contains("http://" + stockHost), origins.toString());

        String origin = "http://" + stockHost;
        var finding = ActiveHeaderScanner.capturedHttpCorsFinding(
                Map.of("Access-Control-Allow-Origin", origin, "Access-Control-Allow-Credentials", "true"),
                200, "GET", 200, origin);
        assertTrue(finding != null && finding.severity == Severity.MEDIUM,
                "expected a MEDIUM finding, got " + finding);
    }

    @Test
    void seededSiteMapHostBecomesAnHttpSubdomainProbeOrigin() {
        // A host Burp knows from its Site map (which Quimera itself never proxied) must still be
        // offered as a forced-HTTP CORS probe origin for the same registrable domain.
        engine.seedSubdomainHost("admin.example.test", "Burp Site map");
        var origins = engine.capturedHttpSameDomainSubdomainOrigins("https://www.example.test/");
        assertTrue(origins.contains("http://admin.example.test"), origins.toString());
        // A different registrable domain is not mixed in.
        engine.seedSubdomainHost("admin.other-site.test", "Burp Site map");
        assertTrue(engine.capturedHttpSameDomainSubdomainOrigins("https://www.example.test/").stream()
                .noneMatch(o -> o.contains("other-site.test")));
    }

    @Test
    void inventorySeparatesTenantsOnAKnownThreeLabelSharedSuffix() {
        var knownSuffixes = Set.of("hosting.test", "storage.hosting.test");
        assertEquals("tenant-a.storage.hosting.test", PassiveSubdomainInventory.registrableDomain(
                "api.tenant-a.storage.hosting.test", knownSuffixes));
        assertEquals("tenant-b.storage.hosting.test", PassiveSubdomainInventory.registrableDomain(
                "static.tenant-b.storage.hosting.test", knownSuffixes));
        assertEquals("", PassiveSubdomainInventory.registrableDomain("storage.hosting.test", knownSuffixes));
    }

    @Test
    void protocolRelativeUserInfoIsNotInventoriedAsTheDestinationHost() {
        var inventory = new PassiveSubdomainInventory();
        inventory.observe(URL, Map.of(), Map.of(), "<a href=\"//stock.example.test@external.example.invalid/\">link</a>");

        assertTrue(inventory.sourcesFor("stock.example.test").isEmpty());
    }

    @Test
    void syntheticProbeTrafficDoesNotPopulateThePassiveInventory() {
        engine.analyzeResponseHeaders("https://stock.example.test/", Map.of("Content-Type", "text/html"),
                Map.of("X-Quimera-Internal-Probe", "1"), 200, "<html></html>", "GET");

        var matches = findings(URL, ORIGIN, ORIGIN, "true", "GET");
        assertEquals(1, matches.size());
        assertTrue(matches.getFirst().issueName.startsWith(HeaderAnalysisEngine.HTTP_CORS_OBSERVATION_PREFIX));
    }

    @Test
    void rejectsExternalLookalikesEvenWhenTheyWereCaptured() {
        engine.analyzeResponseHeaders("https://victim.example.attacker.tld/", Map.of("Content-Type", "text/html"),
                Map.of(), 200, "", "GET");
        var matches = findings(URL, "http://victim.example.attacker.tld", "http://victim.example.attacker.tld", "true", "GET");
        assertEquals(1, matches.size());
        assertEquals(com.b3xal.headeranalyzer.model.Severity.MEDIUM, matches.getFirst().severity);
    }

    @Test
    void discoversSubdomainsFromAbsoluteUrlsInJavaScript() {
        var result = engine.analyzeResponseHeaders(URL,
                Map.of("Access-Control-Allow-Origin", ORIGIN, "Access-Control-Allow-Credentials", "true",
                        "Content-Type", "text/html"),
                Map.of("Origin", ORIGIN), 200, "window.open('http://stock.example.test/store')", "GET");
        assertEquals(1, result.findings.stream().filter(f -> f.issueName.startsWith(
                HeaderAnalysisEngine.HTTP_SAME_DOMAIN_CORS_OBSERVATION_PREFIX)).count());
    }

    @Test
    void discoversSubdomainsFromProtocolRelativeMarkupAndRedirectHeaders() {
        var markup = engine.analyzeResponseHeaders(URL,
                Map.of("Access-Control-Allow-Origin", ORIGIN, "Access-Control-Allow-Credentials", "true",
                        "Content-Type", "text/html"),
                Map.of("Origin", ORIGIN), 200, "<script src=\"//stock.example.test/app.js\"></script>", "GET");
        assertEquals(1, markup.findings.stream().filter(f -> f.issueName.startsWith(
                HeaderAnalysisEngine.HTTP_SAME_DOMAIN_CORS_OBSERVATION_PREFIX)).count());

        HeaderAnalysisEngine redirectEngine = new HeaderAnalysisEngine(new RuleStore(null), new QuimeraSettings());
        var redirect = redirectEngine.analyzeResponseHeaders(URL,
                Map.of("Access-Control-Allow-Origin", ORIGIN, "Access-Control-Allow-Credentials", "true",
                        "Location", "https://stock.example.test/inventory", "Content-Type", "application/json"),
                Map.of("Origin", ORIGIN), 200, "{}", "GET");
        assertEquals(1, redirect.findings.stream().filter(f -> f.issueName.startsWith(
                HeaderAnalysisEngine.HTTP_SAME_DOMAIN_CORS_OBSERVATION_PREFIX)).count());
    }

    @Test
    void discoversEscapedJavaScriptAndRefererButNotPathTextThatLooksLikeAHost() {
        var escaped = engine.analyzeResponseHeaders(URL,
                Map.of("Access-Control-Allow-Origin", ORIGIN, "Access-Control-Allow-Credentials", "true",
                        "Content-Type", "text/html"),
                Map.of("Origin", ORIGIN), 200, "const stock = 'http:\\/\\/stock.example.test\\/check';", "GET");
        assertEquals(1, escaped.findings.stream().filter(f -> f.issueName.startsWith(
                HeaderAnalysisEngine.HTTP_SAME_DOMAIN_CORS_OBSERVATION_PREFIX)).count());

        HeaderAnalysisEngine refererEngine = new HeaderAnalysisEngine(new RuleStore(null), new QuimeraSettings());
        var referer = refererEngine.analyzeResponseHeaders(URL,
                Map.of("Access-Control-Allow-Origin", ORIGIN, "Access-Control-Allow-Credentials", "true",
                        "Content-Type", "application/json"),
                Map.of("Origin", ORIGIN, "Referer", "https://stock.example.test/store"), 200, "{}", "GET");
        assertEquals(1, referer.findings.stream().filter(f -> f.issueName.startsWith(
                HeaderAnalysisEngine.HTTP_SAME_DOMAIN_CORS_OBSERVATION_PREFIX)).count());

        HeaderAnalysisEngine pathEngine = new HeaderAnalysisEngine(new RuleStore(null), new QuimeraSettings());
        var pathText = pathEngine.analyzeResponseHeaders(URL,
                Map.of("Access-Control-Allow-Origin", ORIGIN, "Access-Control-Allow-Credentials", "true",
                        "Content-Type", "text/html"),
                Map.of("Origin", ORIGIN), 200,
                "https://example.test/assets//stock.example.test/not-an-origin", "GET");
        assertEquals(com.b3xal.headeranalyzer.model.Severity.MEDIUM, pathText.findings.stream()
                .filter(f -> f.issueName.startsWith(HeaderAnalysisEngine.HTTP_CORS_OBSERVATION_PREFIX))
                .findFirst().orElseThrow().severity);
    }

    @Test
    void originHeaderAloneNeverMakesASubdomainKnown() {
        var matches = findings(URL, ORIGIN, ORIGIN, "true", "GET");
        assertEquals(1, matches.size());
        assertEquals(com.b3xal.headeranalyzer.model.Severity.MEDIUM, matches.getFirst().severity);
    }

    private void captureStockSubdomain() {
        engine.analyzeResponseHeaders("https://stock.example.test/", Map.of("Content-Type", "text/html"),
                Map.of(), 200, "", "GET");
    }

    private List<HeaderFinding> findings(String url, String origin, String allowed, String credentials, String method) {
        return engine.analyzeResponseHeaders(url,
                Map.of("Access-Control-Allow-Origin", allowed, "Access-Control-Allow-Credentials", credentials,
                        "Content-Type", "application/json"),
                Map.of("Origin", origin), 200, "{}", method).findings.stream()
                .filter(finding -> finding.issueName.startsWith("CORS allows a plaintext HTTP"))
                .toList();
    }
}
