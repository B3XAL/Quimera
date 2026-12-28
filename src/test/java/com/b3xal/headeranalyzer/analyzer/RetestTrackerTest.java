package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.model.Confidence;
import com.b3xal.headeranalyzer.model.FindingStatus;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.Severity;
import com.b3xal.headeranalyzer.model.UrlAnalysisResult;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RetestTrackerTest {

    private static final String PATH = "/account?view=compact";
    private static final HeaderFinding HSTS = finding("Missing HSTS", "Strict-Transport-Security", null,
            HeaderFinding.Category.SECURITY_MISSING);
    private static final HeaderFinding REFERRER = finding("Unsafe referrer policy", "Referrer-Policy", "unsafe-url",
            HeaderFinding.Category.SECURITY_MISCONFIGURED);
    private final RetestTracker tracker = new RetestTracker();

    @Test
    void countsChangedIdentitiesEvenWhenTheTotalCountIsTheSame() {
        var before = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html"), HSTS);
        var fresh = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html; charset=utf-8",
                "Strict-Transport-Security", "max-age=31536000"), REFERRER);
        var verification = tracker.verify(before, fresh);

        assertEquals("Retest complete · 1 resolved · 1 open", verification.summary());
        assertEquals(List.of(REFERRER), RetestTracker.display(verification.result(), false).findings);
        assertEquals(2, RetestTracker.display(verification.result(), true).findings.size());
        var record = RetestTracker.recordFor(verification.result(), HSTS).orElseThrow();
        assertEquals(FindingStatus.RESOLVED, record.status());
        assertTrue(record.verificationEvidence().contains("Strict-Transport-Security: max-age=31536000"));
        assertTrue(record.verificationEvidence().contains("HTTP 200"));
    }

    @Test
    void onlyTheVerifiedRequestVariantResolvesAndReopens() {
        var before = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html"), HSTS);
        var clean = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html"));
        var resolved = tracker.verify(before, clean).result();

        var otherQuery = capture("/account?view=full", "GET", 200, clean.rawHeaders, HSTS);
        var otherMethod = capture(PATH, "POST", 200, clean.rawHeaders, HSTS);
        for (var other : List.of(otherQuery, otherMethod)) {
            tracker.observe(resolved, other);
            assertTrue(other.retestRecords.isEmpty());
            assertEquals(List.of(HSTS), RetestTracker.display(other, false).findings);
            assertTrue(tracker.verify(before, other).summary().contains("request or resource changed"));
        }

        var reappeared = capture(PATH, "GET", 200, clean.rawHeaders, HSTS);
        tracker.observe(resolved, reappeared);
        assertEquals(FindingStatus.REOPENED, RetestTracker.recordFor(reappeared, HSTS).orElseThrow().status());
        assertEquals(List.of(HSTS), RetestTracker.display(reappeared, false).findings);
    }

    @Test
    void keepsOriginalEvidenceOnAuthenticationChallengeOrLoginBounce() {
        var before = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html"), HSTS);
        var softLogin = capture(PATH, "GET", 200, before.rawHeaders);
        softLogin.rawResponse = "<form><input name='password' type = 'password'></form>";
        for (var rejected : List.of(
                capture(PATH, "GET", 401, Map.of("WWW-Authenticate", "Bearer")),
                capture(PATH, "GET", 403, Map.of()),
                capture(PATH, "GET", 407, Map.of()),
                capture(PATH, "GET", 302, Map.of("Location", "/sign-in?next=account")),
                softLogin)) {
            var verification = tracker.verify(before, rejected);
            assertTrue(verification.summary().startsWith("Retest inconclusive"));
            var record = RetestTracker.recordFor(verification.result(), HSTS).orElseThrow();
            assertEquals(FindingStatus.OPEN, record.status());
            assertTrue(record.inconclusiveReason().toLowerCase().contains("authentication"));
            assertEquals(200, verification.result().statusCode);
            assertEquals(List.of(HSTS), RetestTracker.display(verification.result(), false).findings);
        }
    }

    @Test
    void noResponseAndIncompleteRepresentationsNeverResolve() {
        HeaderFinding body = finding("Synthetic body disclosure", "(response body)", "fixture-value",
                HeaderFinding.Category.INFORMATION_DISCLOSURE);
        var before = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html"), body);
        var empty = capture(PATH, "GET", 200, before.rawHeaders);
        empty.contentLength = 0;
        var partial = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html", "Content-Range", "bytes 0-19/120"));
        assertTrue(tracker.verify(before, null).summary().contains("No usable response"));
        for (var nonComparable : List.of(empty, partial,
                capture(PATH, "GET", 204, before.rawHeaders), capture(PATH, "GET", 206, before.rawHeaders),
                capture(PATH, "GET", 304, before.rawHeaders), capture(PATH, "GET", 500, before.rawHeaders),
                capture(PATH, "GET", 200, Map.of("Content-Type", "application/json")))) {
            var verification = tracker.verify(before, nonComparable);
            assertTrue(verification.summary().startsWith("Retest inconclusive"));
            assertEquals(List.of(body), RetestTracker.display(verification.result(), false).findings);
        }
    }

    @Test
    void verifiesRealServerFindingsOnTheSame301WithoutRequiringABody() {
        var engine = new HeaderAnalysisEngine(new RuleStore(null), new QuimeraSettings());
        var originalHeaders = Map.of("Location", "/account/overview", "Server", "nginx/1.26.3", "Content-Type", "text/html");
        var before = analyzeRedirect(engine, 301, originalHeaders, "Moved");
        var reported = before.findings.stream().filter(f -> f.headerName.equalsIgnoreCase("Server")).toList();
        assertFalse(reported.isEmpty());

        var repeated = analyzeRedirect(engine, 301, originalHeaders, "");
        var stillPresent = tracker.verify(before, repeated);
        for (HeaderFinding finding : reported) {
            var record = RetestTracker.recordFor(stillPresent.result(), finding).orElseThrow();
            assertEquals(FindingStatus.OPEN, record.status());
            assertNull(record.inconclusiveReason());
        }

        var fixed = analyzeRedirect(engine, 301, Map.of("location", "https://example.test/account/overview"), "");
        var resolved = tracker.verify(stillPresent.result(), fixed);
        for (HeaderFinding finding : reported) {
            var record = RetestTracker.recordFor(resolved.result(), finding).orElseThrow();
            assertEquals(FindingStatus.RESOLVED, record.status());
            assertTrue(record.verificationEvidence().contains("HTTP 301"));
        }
        assertTrue(RetestTracker.display(resolved.result(), false).findings.stream()
                .noneMatch(f -> f.headerName.equalsIgnoreCase("Server")));

        var reappeared = analyzeRedirect(engine, 301, originalHeaders, "");
        tracker.observe(resolved.result(), reappeared);
        for (HeaderFinding finding : reported) {
            assertEquals(FindingStatus.REOPENED, RetestTracker.recordFor(reappeared, finding).orElseThrow().status());
        }
    }

    @Test
    void verifiesBuiltInTechnologyHeadersOnTheRedirectThatCarriesThem() {
        var engine = new HeaderAnalysisEngine(new RuleStore(null), new QuimeraSettings());
        Map.of("X-Powered-By", "DemoRuntime", "X-Generator", "SampleCMS 4.2", "X-AspNetMvc-Version", "4.2")
                .forEach((header, value) -> {
                    var redirectHeaders = Map.of("Location", "/account/overview", header, value);
                    var before = analyzeRedirect(engine, 301, redirectHeaders, "");
                    var finding = before.findings.stream().filter(f -> f.headerName.equalsIgnoreCase(header))
                            .findFirst().orElseThrow();

                    var repeated = tracker.verify(before, analyzeRedirect(engine, 301, redirectHeaders, ""));
                    var unchanged = RetestTracker.recordFor(repeated.result(), finding).orElseThrow();
                    assertEquals(FindingStatus.OPEN, unchanged.status(), header);
                    assertNull(unchanged.inconclusiveReason(), header);

                    var changed = tracker.verify(before, analyzeRedirect(engine, 301, Map.of("Location", "/other"), ""));
                    assertTrue(RetestTracker.recordFor(changed.result(), finding).orElseThrow()
                            .inconclusiveReason().contains("destination changed"), header);

                    var cleaned = analyzeRedirect(engine, 301, Map.of("Location", "/account/overview"), "");
                    var resolved = tracker.verify(repeated.result(), cleaned).result();
                    assertEquals(FindingStatus.RESOLVED, RetestTracker.recordFor(resolved, finding).orElseThrow().status(), header);

                    var reappeared = analyzeRedirect(engine, 301, redirectHeaders, "");
                    tracker.observe(resolved, reappeared);
                    assertEquals(FindingStatus.REOPENED,
                            RetestTracker.recordFor(reappeared, finding).orElseThrow().status(), header);
                });
    }

    @Test
    void changedRedirectsCertifyNeitherServerNorTheOriginalResource() {
        HeaderFinding server = finding("Server exact version disclosure", "Server", "nginx/1.26.3",
                HeaderFinding.Category.INFORMATION_DISCLOSURE);
        var original = capture(PATH, "GET", 301, Map.of("Location", "/next?view=compact", "Server", server.headerValue), server);
        for (var response : List.of(
                capture(PATH, "GET", 301, Map.of("Location", "/next?view=full")),
                capture(PATH, "GET", 301, Map.of("Location", "https://other.example.test/next?view=compact")),
                capture(PATH, "GET", 301, Map.of("Location", "/sign-in?next=account")),
                capture(PATH, "GET", 301, Map.of("Location", "/next?view=compact", "WWW-Authenticate", "Bearer")),
                capture(PATH, "GET", 301, Map.of("Location", "/next?view=compact, /other")),
                capture(PATH, "GET", 301, Map.of()),
                capture(PATH, "GET", 302, Map.of("Location", "/next?view=compact")),
                capture(PATH, "GET", 200, Map.of()),
                capture(PATH, "GET", 304, Map.of("Location", "/next?view=compact")))) {
            var verification = tracker.verify(original, response);
            assertTrue(verification.summary().startsWith("Retest inconclusive"), verification.summary());
            assertEquals(List.of(server), RetestTracker.display(verification.result(), false).findings);
        }
    }

    @Test
    void queryOnlyRedirectsKeepTheOriginalPathWhenCompared() {
        HeaderFinding server = finding("Server exact version disclosure", "Server", "nginx/1.26.3",
                HeaderFinding.Category.INFORMATION_DISCLOSURE);
        var original = capture(PATH, "GET", 301, Map.of("Location", "?view=full", "Server", server.headerValue), server);
        var samePath = capture(PATH, "GET", 301, Map.of("Location", "/account?view=full"));
        var rootPath = capture(PATH, "GET", 301, Map.of("Location", "/?view=full"));
        assertEquals(FindingStatus.RESOLVED, RetestTracker.recordFor(tracker.verify(original, samePath).result(), server)
                .orElseThrow().status());
        assertTrue(tracker.verify(original, rootPath).summary().contains("destination changed"));
    }

    @Test
    void comparableRedirectDoesNotResolveFindingsThatRequireOtherEvidence() {
        HeaderFinding server = finding("Server technology family disclosure", "Server", "nginx",
                HeaderFinding.Category.INFORMATION_DISCLOSURE);
        HeaderFinding body = finding("Synthetic body disclosure", "(response body)", "fixture-value",
                HeaderFinding.Category.INFORMATION_DISCLOSURE);
        var original = capture(PATH, "GET", 301, Map.of("Location", "/next", "Server", server.headerValue), server, body);
        var fresh = capture(PATH, "GET", 301, Map.of("Location", "/next"));
        var verification = tracker.verify(original, fresh);
        assertEquals(FindingStatus.RESOLVED, RetestTracker.recordFor(verification.result(), server).orElseThrow().status());
        assertEquals(FindingStatus.OPEN, RetestTracker.recordFor(verification.result(), body).orElseThrow().status());
        assertEquals(List.of(body), RetestTracker.display(verification.result(), false).findings);
        assertTrue(RetestTracker.recordFor(verification.result(), body).orElseThrow()
                .inconclusiveReason().contains("comparable evidence"));

        var unrelatedRedirect = capture(PATH, "GET", 301, Map.of("Location", "/other", "Server", server.headerValue), server);
        tracker.observe(verification.result(), unrelatedRedirect);
        assertEquals(FindingStatus.REOPENED, RetestTracker.recordFor(unrelatedRedirect, server).orElseThrow().status());
    }

    @Test
    void preservesAnUnverifiedCookieWhileClosingAnIndependentHeaderFinding() {
        HeaderFinding cookie = finding("Cookie missing Secure: sid", "Set-Cookie", "sid=fixture-value; Path=/",
                HeaderFinding.Category.COOKIE);
        var before = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html", "Set-Cookie", cookie.headerValue),
                cookie, HSTS);
        var unrelatedCookie = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html",
                "Set-Cookie", "preferences=compact; Secure"));
        var verification = tracker.verify(before, unrelatedCookie);
        assertEquals("Retest complete · 1 resolved · 1 open · 1 inconclusive", verification.summary());
        assertEquals(List.of(cookie), RetestTracker.display(verification.result(), false).findings);
        assertTrue(RetestTracker.recordFor(verification.result(), cookie).orElseThrow()
                .inconclusiveReason().contains("not issued"));
        var corrected = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html",
                "Set-Cookie", "preferences=compact; Secure\nsid=reissued-fixture; Secure"));
        var verifiedAgain = tracker.verify(verification.result(), corrected);
        assertTrue(RetestTracker.display(verifiedAgain.result(), false).findings.isEmpty());
    }

    @Test
    void noNegativeEvidenceFromAnExistingProbeKeepsItsFinding() {
        var before = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html"), HSTS);
        before.probeLabel = "Sample verification";
        var result = tracker.verify(before, null);
        assertEquals("Retest inconclusive · No comparable verification evidence", result.summary());
        assertEquals(List.of(HSTS), RetestTracker.display(result.result(), false).findings);
    }

    @Test
    void checksHeaderPresenceOnBodylessResponsesButKeepsDocumentChecksPending() {
        HeaderFinding document = finding("Synthetic document policy", "Content-Security-Policy", null,
                HeaderFinding.Category.CSP);
        var headers = Map.of("Content-Type", "text/html");
        var before = capture(PATH, "GET", 204, headers, HSTS, document);
        var fresh = capture(PATH, "GET", 204, Map.of("Strict-Transport-Security", "max-age=31536000"));
        fresh.contentLength = 0;
        var result = tracker.verify(before, fresh).result();
        assertEquals(FindingStatus.RESOLVED, RetestTracker.recordFor(result, HSTS).orElseThrow().status());
        var documentRecord = RetestTracker.recordFor(result, document).orElseThrow();
        assertEquals(FindingStatus.OPEN, documentRecord.status());
        assertTrue(documentRecord.inconclusiveReason().contains("body") || documentRecord.inconclusiveReason().contains("type"));
    }

    @Test
    void separatelyVerifiesCookieIssuanceAndTextOnARedirect() {
        String originalCookie = "sid=fixture-original; Path=/";
        HeaderFinding cookie = finding("Cookie missing Secure: sid", "Set-Cookie", originalCookie,
                HeaderFinding.Category.COOKIE);
        HeaderFinding body = finding("Synthetic body credential", "(response body)", "fixture-dummy",
                HeaderFinding.Category.AUTH);
        var before = capture(PATH, "GET", 303, Map.of("Location", "/next", "Set-Cookie", originalCookie,
                "Content-Type", "text/plain"), cookie, body);
        var fresh = capture(PATH, "GET", 303, Map.of("Location", "/next", "Set-Cookie",
                "sid=fixture-updated; Path=/; Secure", "Content-Type", "text/plain"));
        fresh.contentLength = 0;
        var empty = tracker.verify(before, fresh).result();
        assertEquals(FindingStatus.RESOLVED, RetestTracker.recordFor(empty, cookie).orElseThrow().status());
        assertEquals(FindingStatus.OPEN, RetestTracker.recordFor(empty, body).orElseThrow().status());
        assertTrue(RetestTracker.recordFor(empty, body).orElseThrow().inconclusiveReason().contains("body"));

        var withBody = capture(PATH, "GET", 303, Map.of("Location", "/next", "Content-Type", "text/plain"));
        withBody.rawResponse = "HTTP/1.1 303 See Other\r\n\r\nNext page available";
        var complete = tracker.verify(before, withBody).result();
        assertEquals(FindingStatus.RESOLVED, RetestTracker.recordFor(complete, body).orElseThrow().status());
        assertTrue(RetestTracker.recordFor(complete, cookie).orElseThrow().inconclusiveReason().contains("not issued"));
    }

    @Test
    void aPositiveHeaderFindingConfirmsTheExposureEvenIfTheRedirectChanged() {
        HeaderFinding disclosure = finding("X-Powered-By technology family disclosure", "X-Powered-By", "DemoRuntime",
                HeaderFinding.Category.INFORMATION_DISCLOSURE);
        var before = capture(PATH, "GET", 301, Map.of("Location", "/next"), disclosure);
        var fresh = capture(PATH, "GET", 302, Map.of("Location", "/sign-in", "X-Powered-By", "DemoRuntime"), disclosure);
        var verification = tracker.verify(before, fresh);
        assertEquals(fresh, verification.result());
        var record = RetestTracker.recordFor(verification.result(), disclosure).orElseThrow();
        assertEquals(FindingStatus.OPEN, record.status());
        assertNull(record.inconclusiveReason());
        assertEquals(302, record.responseStatus());
    }

    @Test
    void keepsStatefulAndRequestCredentialFindingsPendingOnAnUnchangedHttpExchange() {
        HeaderFinding request = finding("Synthetic request credential", "(request body)", "fixture-dummy",
                HeaderFinding.Category.AUTH);
        HeaderFinding lifecycle = finding("Synthetic session lifecycle condition", "sid", "fixture-sid",
                HeaderFinding.Category.COOKIE);
        var before = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html"), request, lifecycle);
        var fresh = capture(PATH, "GET", 200, before.rawHeaders);
        var verification = tracker.verify(before, fresh);
        assertTrue(verification.summary().startsWith("Retest inconclusive"));
        assertTrue(RetestTracker.recordFor(verification.result(), request).orElseThrow()
                .inconclusiveReason().contains("request credential"));
        assertTrue(RetestTracker.recordFor(verification.result(), lifecycle).orElseThrow()
                .inconclusiveReason().contains("session workflow"));
    }

    @Test
    void recognizesPositiveProbeEvidenceWithoutAssumingThatAnAbsentProbeFindingIsFixed() {
        HeaderFinding first = finding("Synthetic probe evidence", "(probe)", "fixture-a", HeaderFinding.Category.ACTIVE);
        HeaderFinding second = finding("Other synthetic probe evidence", "(probe)", "fixture-b", HeaderFinding.Category.ACTIVE);
        var before = capture(PATH, "GET", 200, Map.of(), first, second);
        before.probeLabel = "Synthetic comparison";
        var fresh = capture(PATH, "GET", 200, Map.of(), first);
        fresh.probeLabel = before.probeLabel;
        var result = tracker.verify(before, fresh).result();
        assertNull(RetestTracker.recordFor(result, first).orElseThrow().inconclusiveReason());
        assertEquals(FindingStatus.OPEN, RetestTracker.recordFor(result, second).orElseThrow().status());
        assertTrue(RetestTracker.recordFor(result, second).orElseThrow().inconclusiveReason().contains("negative evidence"));
    }

    @Test
    void disabledRulesRemainPendingInsteadOfBeingMarkedFixed() {
        var rules = new RuleStore(null);
        var engine = new HeaderAnalysisEngine(rules, new QuimeraSettings());
        var headers = Map.of("Location", "/account/overview", "X-Powered-By", "DemoRuntime");
        var before = analyzeRedirect(engine, 301, headers, "");
        var original = before.findings.stream().filter(f -> f.headerName.equalsIgnoreCase("X-Powered-By"))
                .findFirst().orElseThrow();
        var rule = rules.all().stream().filter(r -> r.headerName.equalsIgnoreCase("X-Powered-By")).findFirst().orElseThrow();
        rule.enabled = false;
        var fresh = analyzeRedirect(engine, 301, headers, "");
        var result = tracker.verify(before, fresh, finding -> engine.unavailableRetestCheck(before.url, finding)).result();
        var record = RetestTracker.recordFor(result, original).orElseThrow();
        assertEquals(FindingStatus.OPEN, record.status());
        assertTrue(record.inconclusiveReason().contains("disabled"));
    }

    @Test
    void projectRoundTripPreservesResolvedOnlyRowsAndOriginalEvidence() {
        var before = capture(PATH, "GET", 200, Map.of("Content-Type", "text/html"), HSTS);
        var clean = capture(PATH, "GET", 200, before.rawHeaders);
        var resolved = tracker.verify(before, clean).result();
        ResultStore store = new ResultStore(null, null);
        var restored = store.fromJson(store.toJson(resolved));
        assertTrue(restored.findings.isEmpty());
        assertTrue(RetestTracker.display(restored, false).findings.isEmpty());
        var history = RetestTracker.display(restored, true);
        assertEquals(HSTS.evidence, history.findings.getFirst().evidence);
        assertEquals(resolved.retestRecords.getFirst().resolvedAt(), restored.retestRecords.getFirst().resolvedAt());
        assertEquals(resolved.retestRecords.getFirst().verificationEvidence(),
                restored.retestRecords.getFirst().verificationEvidence());

        var noResponse = tracker.verify(restored, null).result();
        assertTrue(RetestTracker.display(noResponse, false).findings.isEmpty());
        assertTrue(noResponse.retestRecords.getFirst().statusSummary().startsWith("Resolved"));
        assertFalse(noResponse.retestRecords.getFirst().verificationEvidence().isBlank());
    }

    private static UrlAnalysisResult capture(String path, String method, int status,
                                             Map<String, String> headers, HeaderFinding... findings) {
        var result = new UrlAnalysisResult("https://example.test/account", "example.test", path,
                List.of(findings), headers);
        result.method = method;
        result.statusCode = status;
        result.contentLength = 120;
        return result;
    }

    private static UrlAnalysisResult analyzeRedirect(HeaderAnalysisEngine engine, int status,
                                                     Map<String, String> headers, String body) {
        var result = engine.analyze("https://example.test" + PATH, headers, Map.of(), status, body, "GET", true);
        result.method = "GET";
        result.statusCode = status;
        result.contentLength = body.length();
        return result;
    }

    private static HeaderFinding finding(String title, String header, String value, HeaderFinding.Category category) {
        return new HeaderFinding(title, header, value, "Synthetic finding", "Original synthetic evidence",
                Severity.LOW, Confidence.CERTAIN, category);
    }
}
