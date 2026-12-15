package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.config.QuimeraSettings.PassiveGroup;
import com.b3xal.headeranalyzer.model.FindingStatus;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.UrlAnalysisResult;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CorsPassiveRetestTest {
    private static final String ENDPOINT = "https://api.example.test/account";
    private static final String ORIGIN = "http://stock.example.test";
    private static final Map<String, String> PERMISSIVE = Map.of("Content-Type", "application/json",
            "Access-Control-Allow-Origin", ORIGIN, "Access-Control-Allow-Credentials", "true");
    private static final Map<String, String> FIXED = Map.of("Content-Type", "application/json");
    private final RetestTracker tracker = new RetestTracker();

    @Test
    void discoveringAPreviouslyUnknownSubdomainDoesNotMarkThePolicyResolved() {
        var engine = engine(new QuimeraSettings());
        var before = capture(engine, PERMISSIVE);
        HeaderFinding initial = observations(before).getFirst();
        assertTrue(initial.issueName.startsWith(HeaderAnalysisEngine.HTTP_CORS_OBSERVATION_PREFIX));
        recordSubdomain(engine);
        var after = capture(engine, PERMISSIVE);
        assertTrue(observations(after).getFirst().issueName.startsWith(
                HeaderAnalysisEngine.HTTP_SAME_DOMAIN_CORS_OBSERVATION_PREFIX));

        var verified = tracker.verify(before, after);

        var record = RetestTracker.recordFor(verified.result(), initial).orElseThrow();
        assertEquals(FindingStatus.OPEN, record.status());
        assertNull(record.inconclusiveReason());
        assertEquals(observations(after).getFirst().evidence, record.finding().evidence);
        assertTrue(verified.summary().contains("0 resolved"));
    }

    @Test
    void losingInventoryOnRestartDoesNotMarkThePolicyResolved() {
        var previousEngine = engine(new QuimeraSettings());
        recordSubdomain(previousEngine);
        var before = capture(previousEngine, PERMISSIVE);
        HeaderFinding initial = observations(before).getFirst();
        var fresh = capture(engine(new QuimeraSettings()), PERMISSIVE);
        assertFalse(initial.issueName.equals(observations(fresh).getFirst().issueName));

        var verified = tracker.verify(before, fresh);

        assertEquals(FindingStatus.OPEN, RetestTracker.recordFor(verified.result(), initial).orElseThrow().status());
    }

    @Test
    void disablingSubdomainContextKeepsTheGenericObservationIfSecurityHeadersAreEnabled() {
        var settings = new QuimeraSettings();
        var engine = engine(settings);
        recordSubdomain(engine);
        var groups = EnumSet.allOf(PassiveGroup.class);
        groups.remove(PassiveGroup.CORS);
        settings.setPassiveGroups(groups);

        var fresh = capture(engine, PERMISSIVE);

        assertEquals(1, observations(fresh).size());
        assertTrue(observations(fresh).getFirst().issueName.startsWith(HeaderAnalysisEngine.HTTP_CORS_OBSERVATION_PREFIX));
    }

    @Test
    void hiddenObservationWithTheSameCorsHeadersIsInconclusiveUntilThePolicyChanges() {
        var settings = new QuimeraSettings();
        var groups = EnumSet.allOf(PassiveGroup.class);
        groups.remove(PassiveGroup.HEADERS);
        settings.setPassiveGroups(groups);
        var previousEngine = engine(settings);
        recordSubdomain(previousEngine);
        var before = capture(previousEngine, PERMISSIVE);
        HeaderFinding original = observations(before).getFirst();
        var freshEngine = engine(settings);
        var fresh = capture(freshEngine, PERMISSIVE);
        assertTrue(observations(fresh).isEmpty());

        var stillPresent = tracker.verify(before, fresh, finding -> freshEngine.unavailableRetestCheck(before, finding));
        var record = RetestTracker.recordFor(stillPresent.result(), original).orElseThrow();
        assertEquals(FindingStatus.OPEN, record.status());
        assertTrue(record.inconclusiveReason().contains("still"));

        var fixed = tracker.verify(before, capture(freshEngine, FIXED),
                finding -> freshEngine.unavailableRetestCheck(before, finding));
        assertEquals(FindingStatus.RESOLVED, RetestTracker.recordFor(fixed.result(), original).orElseThrow().status());
    }

    @Test
    void retestDoesNotTreatAnAmbiguousCorsHeaderAsContinuingPermission() {
        var before = capture(engine(new QuimeraSettings()), PERMISSIVE);
        HeaderFinding original = observations(before).getFirst();
        var duplicate = new LinkedHashMap<>(PERMISSIVE);
        duplicate.put("access-control-allow-credentials", "true");
        var fresh = capture(engine(new QuimeraSettings()), duplicate);

        assertTrue(observations(fresh).isEmpty());
        var verified = tracker.verify(before, fresh);

        assertEquals(FindingStatus.RESOLVED, RetestTracker.recordFor(verified.result(), original).orElseThrow().status());
    }

    private static HeaderAnalysisEngine engine(QuimeraSettings settings) {
        return new HeaderAnalysisEngine(new RuleStore(null), settings);
    }

    private static void recordSubdomain(HeaderAnalysisEngine engine) {
        engine.analyzeResponseHeaders("https://stock.example.test/", Map.of(), Map.of(), 200, "{}", "GET");
    }

    private static UrlAnalysisResult capture(HeaderAnalysisEngine engine, Map<String, String> headers) {
        var result = engine.analyzeResponseHeaders(ENDPOINT, headers, Map.of("Origin", ORIGIN), 200, "{}", "GET");
        result.method = "GET";
        result.statusCode = 200;
        result.contentLength = 2;
        return result.withReplacedFindings(observations(result));
    }

    private static List<HeaderFinding> observations(UrlAnalysisResult result) {
        return result.findings.stream().filter(finding -> finding.issueName.startsWith("CORS allows a plaintext HTTP"))
                .toList();
    }
}
