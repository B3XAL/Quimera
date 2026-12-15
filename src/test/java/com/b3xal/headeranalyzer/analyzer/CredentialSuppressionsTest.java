package com.b3xal.headeranalyzer.analyzer;

import burp.api.montoya.persistence.PersistedObject;
import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.UrlAnalysisResult;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class CredentialSuppressionsTest {
    private static final String URL = "https://example.test/assets/app.js";
    private static final String VALUE = "synthetic-8zQ2pV7x-credential";
    private static final String OTHER = "synthetic-W4m9rC3t-credential";
    private static final Map<String, String> HEADERS = Map.of("Content-Type", "application/javascript");

    @Test
    void suppressesOnlyTheChosenValueForTheSameDetectorAndHost() {
        QuimeraSettings settings = new QuimeraSettings();
        var engine = new HeaderAnalysisEngine(new RuleStore(null), settings);
        var original = leaks(engine, URL, "let config = { apiKey: '" + VALUE + "' };").getFirst();
        assertEquals(VALUE, CredentialSuppressions.valueFor(original));
        settings.credentialSuppressions().suppress(URL, original);

        assertTrue(leaks(engine, "https://EXAMPLE.test/another.js", "let config = { \"apiKey\": \"" + VALUE + "\" };").isEmpty());
        assertEquals(1, leaks(engine, "https://cdn.example.test/app.js", "let config = { apiKey: '" + VALUE + "' };").size());
        assertEquals(1, leaks(engine, URL, "let config = { apiKey: '" + OTHER + "' };").size());
        assertEquals(1, leaks(engine, URL, "config.clientSecret = \"" + VALUE + "\";").size());
        assertTrue(new QuimeraSettings().credentialSuppressions().rules().isEmpty());
    }

    @Test
    void persistsOnlyRuleMetadataAndDigestAndCanRestoreItAfterReload() {
        Map<String, String> project = new HashMap<>();
        var engine = new HeaderAnalysisEngine(new RuleStore(null), new QuimeraSettings());
        var finding = leaks(engine, URL, "config.apiKey = '" + VALUE + "';").getFirst();
        var store = new CredentialSuppressions(projectFile(project));
        store.suppress(URL, finding);
        store.suppress(URL, finding);
        assertEquals(1, store.rules().size());
        assertTrue(project.values().stream().noneMatch(data -> data.contains(VALUE) || data.contains("/assets/app.js")));

        var reloaded = new CredentialSuppressions(projectFile(project));
        assertTrue(reloaded.filter(URL, List.of(finding)).isEmpty());
        reloaded.restore(reloaded.rules());
        var restored = new CredentialSuppressions(projectFile(project));
        assertEquals(List.of(finding), restored.filter(URL, List.of(finding)));
    }

    @Test
    void historicalEvidenceRemainsIntactAndRestoringTheRuleRevealsIt() {
        var settings = new QuimeraSettings();
        var engine = new HeaderAnalysisEngine(new RuleStore(null), settings);
        var findings = leaks(engine, URL, "config.apiKey = '" + VALUE + "'; config.apiKey = '" + OTHER + "';");
        assertEquals(2, findings.size());
        var original = new UrlAnalysisResult(URL, "example.test", "/assets/app.js", findings, HEADERS, List.of(),
                LocalDateTime.of(2025, 1, 1, 12, 0));
        original.rawResponse = "detector evidence";
        var rules = settings.credentialSuppressions();
        rules.suppress(URL, findings.getFirst());
        var visible = rules.filter(original);
        assertEquals(List.of(findings.get(1)), visible.findings);
        assertEquals(original.timestamp, visible.timestamp);
        assertEquals(original.rawResponse, visible.rawResponse);
        assertEquals(2, original.findings.size());
        rules.restore(rules.rules());
        assertSame(original, rules.filter(original));
    }

    @Test
    void rejectsNonCredentialAlertsAndRequestCredentials() {
        var store = new CredentialSuppressions(null);
        var headers = AuthHeaderAnalyzer.analyze(URL,
                Map.of("Authorization", "Bearer " + VALUE), new QuimeraSettings().cookiesAndAuthConfig());
        assertThrows(IllegalArgumentException.class, () -> store.suppress(URL, headers.getFirst()));
        assertTrue(store.rules().isEmpty());
    }

    private static List<HeaderFinding> leaks(HeaderAnalysisEngine engine, String url, String body) {
        return engine.analyzeCredentialBodies(url, HEADERS, Map.of(), body, "");
    }

    private static PersistedObject projectFile(Map<String, String> strings) {
        return (PersistedObject) Proxy.newProxyInstance(PersistedObject.class.getClassLoader(),
                new Class<?>[]{PersistedObject.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "getString" -> strings.get((String) args[0]);
                    case "setString" -> { strings.put((String) args[0], (String) args[1]); yield null; }
                    default -> throw new UnsupportedOperationException(method.getName());
                });
    }
}
