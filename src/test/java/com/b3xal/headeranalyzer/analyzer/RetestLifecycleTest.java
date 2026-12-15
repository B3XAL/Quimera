package com.b3xal.headeranalyzer.analyzer;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.model.Confidence;
import com.b3xal.headeranalyzer.model.FindingStatus;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.HeaderFinding.Category;
import com.b3xal.headeranalyzer.model.RetestRecord;
import com.b3xal.headeranalyzer.model.Severity;
import com.b3xal.headeranalyzer.model.TechFinding;
import com.b3xal.headeranalyzer.model.UrlAnalysisResult;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class RetestLifecycleTest {
    private static final String HTML = "<html><body>Fixture</body></html>";
    private static final String URL = "https://example.test";
    private final RuleStore rules = new RuleStore(null);
    private final QuimeraSettings settings = new QuimeraSettings();
    private final HeaderAnalysisEngine engine = new HeaderAnalysisEngine(rules, settings);
    private final RetestTracker tracker = new RetestTracker();
    private final ResultStore store = new ResultStore(null, null);

    private record Case(String label, String path, int status, Map<String, String> beforeHeaders,
                        String beforeBody, Map<String, String> afterHeaders, String afterBody, String title) {}

    @Test
    void closesReopensAndClosesActualPassiveDetectionsAcrossProjectRestoration() {
        rules.add(RuleDefinition.fromHeaderRule(new HeaderRule("X-Example-Policy", "Missing sample header",
                "Synthetic description", Severity.LOW, Confidence.CERTAIN, Category.CUSTOM), false));
        String map = """
                {"version":3,"sources":["src/view.ts"],"names":[],"mappings":"AAAA",
                 "sourcesContent":["const label = 1;"]}
                """;
        String annotatedScript = "const label=1;\n//# sourceMappingURL=data:application/json;base64,"
                + Base64.getEncoder().encodeToString(map.getBytes(StandardCharsets.UTF_8));
        String dirtyScript = "const config={apiKey:'R3m9zB4eD2kVr8sN6pQa'};";
        String redirect = "/next";
        List<Case> cases = List.of(
                new Case("disclosure header", "/old", 301,
                        Map.of("Location", redirect, "X-Powered-By", "DemoRuntime"), "",
                        Map.of("Location", redirect), "", "X-Powered-By technology family disclosure"),
                new Case("identity header", "/identity", 302,
                        Map.of("Location", redirect, "X-User-Id", "sample-user-a"), "",
                        Map.of("Location", redirect), "", "Identity metadata exposed in response header"),
                new Case("document CSP", "/page", 200, Map.of("Content-Type", "text/html"), HTML,
                        Map.of("Content-Type", "text/html", "Content-Security-Policy",
                                "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'"),
                        HTML, "Missing Content Security Policy"),
                new Case("custom rule on a bodyless response", "/policy", 204, Map.of(), "",
                        Map.of("X-Example-Policy", "enabled"), "", "Missing sample header"),
                new Case("set-cookie security", "/session", 200,
                        Map.of("Content-Type", "text/html", "Set-Cookie", "sessionId=fixture-initial; Path=/; HttpOnly"),
                        HTML, Map.of("Content-Type", "text/html", "Set-Cookie",
                                "sessionId=fixture-rotated; Path=/; Secure; HttpOnly; SameSite=Lax"),
                        HTML, "Cookie missing Secure flag: sessionId"),
                new Case("secret in response body", "/settings.js", 200,
                        Map.of("Content-Type", "application/javascript"), dirtyScript,
                        Map.of("Content-Type", "application/javascript"), "const config={layout:'wide'};",
                        "Authentication secret embedded in client-visible response: apiKey"),
                new Case("inline source map", "/module.js", 200,
                        Map.of("Content-Type", "application/javascript"), annotatedScript,
                        Map.of("Content-Type", "application/javascript"), "const label=1;",
                        "Inline source map exposes embedded source content"));
        for (Case sample : cases) {
            var before = analyze(sample, false);
            var original = before.findings.stream().filter(f -> f.issueName.equals(sample.title()))
                    .findFirst().orElseThrow(() -> new AssertionError(sample.label() + ": " + before.findings));
            var firstResolved = verify(before, analyze(sample, true)).result();
            assertEquals(FindingStatus.RESOLVED, record(firstResolved, original).status(), sample.label());
            assertVisible(firstResolved, original, false, sample.label());
            var restored = store.fromJson(store.toJson(firstResolved));
            assertEquals(FindingStatus.RESOLVED, record(restored, original).status(), sample.label());
            assertVisible(restored, original, false, sample.label());

            var old = analyze(sample, false);
            var stale = new UrlAnalysisResult(old.url, old.host, old.path, old.findings, old.rawHeaders,
                    old.techFindings, record(restored, original).checkedAt().minusSeconds(1));
            stale.method = old.method;
            stale.statusCode = old.statusCode;
            stale.contentLength = old.contentLength;
            tracker.observe(restored, stale);
            assertEquals(FindingStatus.RESOLVED, record(stale, original).status(), sample.label());

            var reverted = analyze(sample, false);
            tracker.observe(restored, reverted);
            assertEquals(FindingStatus.REOPENED, record(reverted, original).status(), sample.label());
            assertVisible(reverted, original, true, sample.label());

            var unavailable = verify(reverted, null).result();
            assertEquals(FindingStatus.REOPENED, record(unavailable, original).status(), sample.label());
            assertNotNull(record(unavailable, original).inconclusiveReason(), sample.label());
            assertVisible(unavailable, original, true, sample.label());
            var resolvedAgain = verify(unavailable, analyze(sample, true)).result();
            var latest = record(resolvedAgain, original);
            assertEquals(FindingStatus.RESOLVED, latest.status(), sample.label());
            assertEquals(latest.checkedAt(), latest.resolvedAt(), sample.label());
            assertVisible(resolvedAgain, original, false, sample.label());
        }
    }

    @Test
    void cookieBranchesWithTheSameNameHaveIndependentRetestStates() {
        String project = "sessionId=fixture-project; Path=/Project";
        String root = "sessionId=fixture-root; Path=/";
        var projectFinding = cookieFinding(project);
        var rootFinding = cookieFinding(root);
        var before = synthetic("GET", 200, Map.of("Set-Cookie", project + "\n" + root), projectFinding, rootFinding);
        String cleanRoot = "sessionId=fixture-rotated; Path=/; Secure";
        String otherCookie = "sessionId=fixture-other; Path=/project; Secure";
        var fresh = synthetic("GET", 200, Map.of("Set-Cookie", cleanRoot + "\n" + otherCookie));
        var verified = verify(before, fresh).result();
        assertEquals(FindingStatus.RESOLVED, record(verified, rootFinding).status());
        assertEquals(FindingStatus.OPEN, record(verified, projectFinding).status());
        assertTrue(record(verified, projectFinding).inconclusiveReason().contains("not issued"));
        assertEquals(List.of(projectFinding), RetestTracker.display(verified, false).findings);
        assertEquals(2, RetestTracker.display(verified, true).findings.size());

        var deletion = synthetic("GET", 200, Map.of("Set-Cookie", project + "; Max-Age=0"));
        var deleted = verify(before, deletion).result();
        assertEquals(FindingStatus.OPEN, record(deleted, projectFinding).status());
        assertTrue(record(deleted, projectFinding).inconclusiveReason().contains("not issued"));
    }

    @Test
    void aJwtInTwoCookieScopesRequiresBothScopesToBeReissuedIncludingAnEncodedContainer() {
        var encoding = Base64.getUrlEncoder().withoutPadding();
        String header = encoding.encodeToString("{\"alg\":\"HS256\"}".getBytes(StandardCharsets.UTF_8));
        String payload = encoding.encodeToString("{\"given_name\":\"Sample\"}".getBytes(StandardCharsets.UTF_8));
        String token = header + "." + payload + ".fixture_signature";
        String container = encoding.encodeToString(("{\"token\":\"" + token + "\"}").getBytes(StandardCharsets.UTF_8));
        String root = "sampleSession=" + token + "; Path=/; Secure";
        String scoped = "sampleSession=" + container + "; Path=/sample; Secure";
        String rotated = "sampleSession=fixture-root; Path=/; Secure";
        var originalHeaders = Map.of("Content-Type", "text/html", "Set-Cookie", root + "\n" + scoped);
        var before = analyze(new Case("two scopes", "/sample", 200, originalHeaders, HTML, originalHeaders, HTML,
                JwtAnalyzer.PERSONAL_DATA_ISSUE), false);
        var finding = before.findings.stream().filter(f -> f.issueName.equals(JwtAnalyzer.PERSONAL_DATA_ISSUE))
                .findFirst().orElseThrow();
        assertEquals(2, before.findings.stream().filter(f -> f.issueName.equals(finding.issueName)).count());

        var rootOnlyHeaders = Map.of("Content-Type", "text/html", "Set-Cookie", rotated);
        var rootOnly = analyze(new Case("one scope", "/sample", 200, rootOnlyHeaders, HTML, rootOnlyHeaders, HTML,
                finding.issueName), false);
        var partial = record(verify(before, rootOnly).result(), finding);
        assertEquals(FindingStatus.OPEN, partial.status());
        assertTrue(partial.inconclusiveReason().contains("not issued"));

        var cleanHeaders = Map.of("Content-Type", "text/html", "Set-Cookie",
                rotated + "\nsampleSession=fixture-scoped; Path=/sample; Secure");
        var both = analyze(new Case("both scopes", "/sample", 200, cleanHeaders, HTML, cleanHeaders, HTML,
                finding.issueName), false);
        assertEquals(FindingStatus.RESOLVED, record(verify(before, both).result(), finding).status());
    }

    @Test
    void aRepeatedCookieComparisonCanStillBeInconclusiveAfterDeduplication() {
        var config = settings.cookiesAndAuthConfig();
        var analyzer = new CookieConsistencyAnalyzer();
        String full = "sessionId=fixture-a; Path=/; Secure; HttpOnly";
        String weak = "sessionId=fixture-b; Path=/; HttpOnly";
        analyzer.observe(URL + "/account", full, config);
        var comparison = analyzer.observe(URL + "/account", weak, config).stream()
                .filter(f -> f.issueName.contains("Secure is inconsistent")).findFirst().orElseThrow();
        assertTrue(analyzer.observe(URL + "/account", weak, config).isEmpty());

        var before = synthetic("GET", 200, Map.of("Set-Cookie", weak), comparison);
        var repeated = synthetic("GET", 200, Map.of("Set-Cookie", weak));
        var verification = verify(before, repeated).result();
        assertEquals(FindingStatus.OPEN, record(verification, comparison).status());
        assertTrue(record(verification, comparison).inconclusiveReason().contains("multiple responses"));
    }

    @Test
    void aRetestStillChecksCookieFlagsWithoutChangingPassiveSessionHistory() {
        String weak = "sessionId=fixture-a; Path=/; HttpOnly";
        String full = "sessionId=fixture-b; Path=/; Secure; HttpOnly";
        var retestHeaders = Map.of("Content-Type", "text/html", "Set-Cookie", weak);
        var passiveHeaders = Map.of("Content-Type", "text/html", "Set-Cookie", full);
        var sample = new Case("cookie verification", "/account", 200, retestHeaders, HTML, passiveHeaders, HTML,
                "Cookie missing Secure flag: sessionId");
        var retest = analyze(sample, false);
        assertTrue(retest.findings.stream().anyMatch(f -> f.issueName.equals(sample.title())));
        assertFalse(engine.hasSeenCookieViaHttp("example.test", "sessionId"));

        var firstPassive = engine.analyze(URL + "/account", passiveHeaders, 200, HTML, "GET");
        assertFalse(firstPassive.findings.stream().anyMatch(f -> f.issueName.contains("Secure is inconsistent")));
        assertTrue(engine.hasSeenCookieViaHttp("example.test", "sessionId"));
        var nextPassive = engine.analyze(URL + "/account", retestHeaders, 200, HTML, "GET");
        assertTrue(nextPassive.findings.stream().anyMatch(f -> f.issueName.contains("Secure is inconsistent")));
    }

    @Test
    void browserObservationsConfirmPresenceWithoutHttpStatus() {
        var finding = new HeaderFinding("Synthetic browser finding", "(Browser: storage)", "fixture-value",
                "Synthetic description", "Original synthetic evidence", Severity.LOW, Confidence.CERTAIN, Category.STORAGE);
        var before = synthetic("GET", -1, Map.of(), finding);
        before.probeLabel = "browser";
        var captured = synthetic("GET", -1, Map.of(), finding);
        captured.probeLabel = "browser";
        assertNull(record(verify(before, captured).result(), finding).inconclusiveReason());

        var empty = synthetic("GET", -1, Map.of());
        empty.probeLabel = "browser";
        var unverified = verify(before, empty).result();
        assertEquals(FindingStatus.OPEN, record(unverified, finding).status());
        assertTrue(record(unverified, finding).inconclusiveReason().contains("browser observation"));

        var historical = synthetic("GET", -1, Map.of());
        historical.probeLabel = "browser";
        LocalDateTime yesterday = LocalDateTime.now().minusDays(1);
        historical.retestRecords = List.of(new RetestRecord(finding, FindingStatus.RESOLVED, yesterday,
                yesterday, -1, null, "Synthetic prior verification"));
        tracker.observe(historical, captured);
        assertEquals(FindingStatus.REOPENED, record(captured, finding).status());
    }

    @Test
    void delayedEnrichmentRetainsTheCaptureTimeAndCannotReopenAResolvedFinding() {
        HeaderFinding header = new HeaderFinding("Synthetic header disclosure", "Server", "demo-runtime",
                "Synthetic description", "Original synthetic header evidence", Severity.LOW,
                Confidence.CERTAIN, Category.INFORMATION_DISCLOSURE);
        HeaderFinding body = new HeaderFinding("Synthetic body disclosure", "(response body)", "fixture-value",
                "Synthetic description", "Original synthetic body evidence", Severity.LOW, Confidence.CERTAIN, Category.AUTH);
        var oldTime = LocalDateTime.now().minusMinutes(1);
        var before = synthetic("GET", 200, Map.of("Content-Type", "text/html"), header).withCaptureTime(oldTime);
        var clean = synthetic("GET", 200, before.rawHeaders).withCaptureTime(oldTime.plusSeconds(5));
        var closed = verify(before, clean).result();
        var delayed = before.withExtraFindings(List.of(body)).withExtraTechnologies(
                List.of(new TechFinding("Demo Runtime", "1.0", "Server", "demo-runtime")));
        assertEquals(oldTime, delayed.timestamp);
        tracker.observe(closed, delayed);
        assertEquals(FindingStatus.RESOLVED, record(delayed, header).status());
        assertEquals(List.of(body), RetestTracker.display(delayed, false).findings);
    }

    @Test
    void requestBodyIdentitySurvivesPersistenceEvenWithNoArchivedRequestBytes() {
        var first = synthetic("POST", 200, Map.of());
        var other = synthetic("POST", 200, Map.of());
        first.originalRequest = captured(HttpRequest.class, Map.of("body", bodyBytes("view=fixture-a")));
        other.originalRequest = captured(HttpRequest.class, Map.of("body", bodyBytes("view=fixture-b")));
        assertNotEquals(first.rowKey(), other.rowKey());
        var restored = store.fromJson(store.toJson(first));
        assertNull(restored.originalRequest);
        assertEquals(first.rowKey(), restored.rowKey());
    }

    @Test
    void editingAnEnabledRuleCannotMakeIdenticalEvidenceLookResolved() {
        var definition = RuleDefinition.fromHeaderRule(new HeaderRule("X-Example-Mode", List.of(
                new FieldCheck("^demo-unsafe$", FieldCheck.TriggerOn.MATCH, "Synthetic custom policy",
                        "Synthetic description", Severity.LOW, Confidence.CERTAIN, Category.CUSTOM))), false);
        rules.add(definition);
        var headers = Map.of("Content-Type", "text/html", "X-Example-Mode", "demo-unsafe");
        var before = engine.analyze(URL + "/account", headers, Map.of(), 200, HTML, "GET", true);
        before.statusCode = 200;
        before.method = "GET";
        before.contentLength = HTML.length();
        HeaderFinding custom = before.findings.stream().filter(f -> f.issueName.equals("Synthetic custom policy"))
                .findFirst().orElseThrow();
        definition.checks.getFirst().regex = "^demo-other$";
        var sameWire = engine.analyze(URL + "/account", headers, Map.of(), 200, HTML, "GET", true);
        sameWire.statusCode = 200;
        sameWire.method = "GET";
        sameWire.contentLength = HTML.length();
        assertFalse(sameWire.findings.stream().anyMatch(f -> f.issueName.equals(custom.issueName)));
        var verification = tracker.verify(before, sameWire, f -> engine.unavailableRetestCheck(before, f));
        assertEquals(FindingStatus.OPEN, record(verification.result(), custom).status());
        assertTrue(record(verification.result(), custom).inconclusiveReason().contains("current rule"));
    }

    @Test
    void mixedOutcomePreservesTheHistoricalFindingEvidenceThroughProjectRestoration() {
        HeaderFinding header = new HeaderFinding("Synthetic header disclosure", "Server", "demo-runtime",
                "Synthetic description", "Original synthetic header evidence", Severity.LOW,
                Confidence.CERTAIN, Category.INFORMATION_DISCLOSURE);
        HeaderFinding body = new HeaderFinding("Synthetic body disclosure", "(response body)", "fixture-value",
                "Synthetic description", "Found only in the first response", Severity.LOW, Confidence.CERTAIN, Category.AUTH);
        var before = synthetic("GET", 200, Map.of("Content-Type", "text/html"), header, body);
        before.rawResponse = "HTTP/1.1 200 OK\r\n\r\nOriginal fixture-value";
        var denied = synthetic("GET", 401, Map.of("WWW-Authenticate", "Bearer"), header);
        denied.rawResponse = "HTTP/1.1 401 Unauthorized";
        var mixed = verify(before, denied).result();
        var restored = store.fromJson(store.toJson(mixed));
        var historical = record(restored, body);
        assertEquals(401, historical.responseStatus());
        assertEquals(before.timestamp, historical.originalEvidence().capturedAt());
        assertEquals(200, historical.originalEvidence().statusCode());
        assertEquals(before.rawResponse, historical.originalEvidence().responseExcerpt());
        assertNull(record(restored, header).originalEvidence());

        var recovered = synthetic("GET", 200, Map.of("Content-Type", "text/html"), header);
        var rechecked = record(verify(restored, recovered).result(), body);
        assertEquals(FindingStatus.RESOLVED, rechecked.status());
        assertNull(rechecked.inconclusiveReason());
        assertEquals(before.timestamp, rechecked.originalEvidence().capturedAt());
    }

    @Test
    void aLeakBeyondTheAnalyzersBodyLimitDoesNotCountAsResolved() {
        String literal = "const config={apiKey:'R3m9zB4eD2kVr8sN6pQa'};";
        String crypto = "const ciphertext=CryptoJS.AES.encrypt(value, 'fixture-cipher-passphrase');";
        var headers = Map.of("Content-Type", "application/javascript");
        var cases = List.of(
                new Case("credential limit", "/sample.js", 200, headers, literal, headers,
                        " ".repeat(CredentialBodyAnalyzer.MAX_BODY) + literal,
                        "Authentication secret embedded in client-visible response: apiKey"),
                new Case("crypto limit", "/sample.js", 200, headers, crypto, headers,
                        " ".repeat(ClientCryptoKeyAnalyzer.MAX_BODY) + crypto,
                        "Client-delivered symmetric encryption key: CryptoJS AES"));
        for (Case sample : cases) {
            var before = analyze(sample, false);
            var fresh = analyze(sample, true);
            var original = before.findings.stream().filter(f -> f.issueName.equals(sample.title())).findFirst().orElseThrow();
            assertFalse(fresh.findings.stream().anyMatch(f -> f.issueName.equals(sample.title())));
            var record = record(verify(before, fresh).result(), original);
            assertEquals(FindingStatus.OPEN, record.status(), sample.label());
            assertTrue(record.inconclusiveReason().contains("inspection limit"), sample.label());
        }
    }

    @Test
    void aLoginPathInsideTheRedirectQueryDoesNotPreventAHeaderRetest() {
        var header = new HeaderFinding("Synthetic header disclosure", "Server", "demo-runtime",
                "Synthetic description", "Original synthetic header evidence", Severity.LOW,
                Confidence.CERTAIN, Category.INFORMATION_DISCLOSURE);
        String destination = "/public/notice?link=/login";
        var before = synthetic("GET", 301, Map.of("Location", destination, "Server", "demo-runtime"), header);
        var unchangedDestination = synthetic("GET", 301, Map.of("Location", destination));
        assertEquals(FindingStatus.RESOLVED, record(verify(before, unchangedDestination).result(), header).status());

        var actualLogin = synthetic("GET", 301, Map.of("Location", "/login?next=/public/notice"));
        assertTrue(record(verify(before, actualLogin).result(), header).inconclusiveReason().contains("Authentication"));
    }

    @Test
    void onlyAnActivePasswordControlMakesAnHtmlRetestInconclusive() {
        var finding = new HeaderFinding("Synthetic body disclosure", "(response body)", "fixture-value",
                "Synthetic description", "Original synthetic body evidence", Severity.LOW,
                Confidence.CERTAIN, Category.AUTH);
        var headers = Map.of("Content-Type", "text/html");
        var before = synthetic("GET", 200, headers, finding);
        var placeholder = synthetic("GET", 200, headers);
        placeholder.rawResponse = """
                <html><body>
                <!-- <input type='password'> -->
                <script>const text = '<input type="password">';</script>
                <template><input type=password></template>
                <input type=text data-type=password>
                <input value="type='password'">
                </body></html>
                """;
        assertEquals(FindingStatus.RESOLVED, record(verify(before, placeholder).result(), finding).status());

        var activePassword = synthetic("GET", 200, headers);
        activePassword.rawResponse = "<html><body><input value=sample TYPE='Password'></body></html>";
        var blocked = record(verify(before, activePassword).result(), finding);
        assertEquals(FindingStatus.OPEN, blocked.status());
        assertEquals("Possible authentication page", blocked.inconclusiveReason());
    }

    private RetestTracker.Verification verify(UrlAnalysisResult before, UrlAnalysisResult fresh) {
        return tracker.verify(before, fresh, finding -> engine.unavailableRetestCheck(before, finding));
    }

    private UrlAnalysisResult analyze(Case sample, boolean after) {
        var headers = after ? sample.afterHeaders() : sample.beforeHeaders();
        String body = after ? sample.afterBody() : sample.beforeBody();
        String url = URL + sample.path();
        var request = captured(HttpRequest.class, Map.of("url", url, "method", "GET", "headers", List.of(),
                "body", bodyBytes(""), "bodyToString", "", "toString", "GET " + sample.path() + " HTTP/1.1"));
        List<HttpHeader> responseHeaders = headers.entrySet().stream().map(entry -> captured(HttpHeader.class,
                Map.of("name", entry.getKey(), "value", entry.getValue()))).toList();
        var response = captured(HttpResponse.class, Map.of("statusCode", (short) sample.status(),
                "headers", responseHeaders, "body", bodyBytes(body), "bodyToString", body, "toString", body));
        return engine.analyzeRetestExchange(captured(HttpRequestResponse.class,
                Map.of("request", request, "response", response)), null);
    }

    private static ByteArray bodyBytes(String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return captured(ByteArray.class, Map.of("length", bytes.length, "getBytes", bytes));
    }

    private static <T> T captured(Class<T> type, Map<String, ?> values) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
                (proxy, method, args) -> {
                    if (values.containsKey(method.getName())) return values.get(method.getName());
                    throw new UnsupportedOperationException(method.getName());
                }));
    }

    private static RetestRecord record(UrlAnalysisResult result, HeaderFinding finding) {
        return RetestTracker.recordFor(result, finding).orElseThrow();
    }

    private static void assertVisible(UrlAnalysisResult result, HeaderFinding finding, boolean open, String label) {
        assertEquals(open, RetestTracker.display(result, false).findings.stream().anyMatch(f -> f.issueName.equals(finding.issueName)), label);
        assertTrue(RetestTracker.display(result, true).findings.stream().anyMatch(f -> f.issueName.equals(finding.issueName)), label);
    }

    private static HeaderFinding cookieFinding(String raw) {
        return new HeaderFinding("Cookie missing Secure flag: sessionId", "Set-Cookie", raw, "Synthetic description",
                "Original synthetic evidence", Severity.LOW, Confidence.CERTAIN, Category.COOKIE);
    }

    private static UrlAnalysisResult synthetic(String method, int status, Map<String, String> headers,
                                               HeaderFinding... findings) {
        var result = new UrlAnalysisResult(URL + "/account", "example.test", "/account", List.of(findings), headers);
        result.method = method;
        result.statusCode = status;
        result.contentLength = HTML.length();
        result.rawResponse = HTML;
        return result;
    }
}
