package com.b3xal.headeranalyzer.scanner;

import com.b3xal.headeranalyzer.analyzer.SerializedCookieAnalyzer;
import com.b3xal.headeranalyzer.analyzer.AuthHeaderAnalyzer;
import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.Severity;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class NativeAuthIssuePublisherTest {
    @Test
    void deduplicatesAcrossCookieHeadersAndKeepsDistinctCookieNames() {
        var settings = new QuimeraSettings();
        settings.setJwtEnabled(false);
        settings.setQueryStringTokenEnabled(false);
        settings.setPassiveGroups(java.util.Set.of(QuimeraSettings.PassiveGroup.SERIALIZATION));
        var config = settings.cookiesAndAuthConfig();
        var findings = AuthHeaderAnalyzer.analyze("https://example.test/",
                java.util.Map.of("Cookie", "state=BAhbAA==; other=BAhbAA=="), config);
        assertEquals(2, findings.size());
        assertTrue(findings.stream().allMatch(settings::acceptsPassive));
        assertTrue(findings.stream().allMatch(NativeAuthIssuePublisher::publishable));
        var response = SerializedCookieAnalyzer.analyze("state", "BAhbAA==", "Set-Cookie", config).getFirst();
        assertEquals(NativeIssueDeduplicator.issueKey(response), NativeIssueDeduplicator.issueKey(findings.getFirst()));
        assertNotEquals(NativeIssueDeduplicator.issueKey(response), NativeIssueDeduplicator.issueKey(findings.getLast()));
    }

    @Test
    void publishesSerializedCookieAsInformationAndKeepsRoutineInventoryFiltered() {
        HeaderFinding serialized = SerializedCookieAnalyzer.analyze(
                "state", "BAhbAA==", "Set-Cookie", new QuimeraSettings().cookiesAndAuthConfig()).getFirst();
        assertEquals(Severity.INFORMATION, serialized.severity);
        assertTrue(NativeAuthIssuePublisher.publishable(serialized));
        assertTrue(IssueFormatting.buildDetail(serialized, IssueFormatting.SOURCE_HTTP).contains("Ruby Marshal"));
        assertTrue(IssueFormatting.buildRemediation(serialized).contains("cookie"));

        HeaderFinding inventory = new HeaderFinding("Authentication cookie observed: state",
                "Set-Cookie", null, "", "", Severity.INFORMATION, serialized.confidence, HeaderFinding.Category.AUTH);
        assertFalse(NativeAuthIssuePublisher.publishable(inventory));
    }
}
