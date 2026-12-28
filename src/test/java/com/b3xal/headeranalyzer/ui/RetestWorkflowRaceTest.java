package com.b3xal.headeranalyzer.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.Theme;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import com.b3xal.headeranalyzer.analyzer.HeaderAnalysisEngine;
import com.b3xal.headeranalyzer.analyzer.ResultStore;
import com.b3xal.headeranalyzer.analyzer.RetestTracker;
import com.b3xal.headeranalyzer.analyzer.RuleStore;
import com.b3xal.headeranalyzer.analyzer.SessionInvalidationProbe;
import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.model.*;
import org.junit.jupiter.api.Test;

import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import java.awt.Font;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;

class RetestWorkflowRaceTest {
    private static final String HOST = "example.test";
    private static final String URL = "https://" + HOST + "/sample";
    private static final HeaderFinding FINDING = new HeaderFinding("Synthetic header disclosure", "Server", "demo-runtime",
            "Synthetic description", "Original synthetic header evidence", Severity.LOW,
            Confidence.CERTAIN, HeaderFinding.Category.INFORMATION_DISCLOSURE);

    private record Fixture(QuimeraTab tab, RetestTracker tracker, ConcurrentHashMap<String, DomainData> domains)
            implements AutoCloseable {
        UrlAnalysisResult latest(UrlAnalysisResult source) {
            return domains.get(HOST).getUrlResults().get(source.rowKey());
        }

        @Override public void close() {
            tab.shutdown();
        }
    }

    @Test
    void clearInvalidatesAnOutstandingRetestEvenIfTheSamePageIsCapturedAgain() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try (Fixture fixture = fixture()) {
                var old = LocalDateTime.now().minusMinutes(1);
                var before = capture("GET", "", old, FINDING);
                fixture.tab().onResultAdded(before);
                var finish = fixture.tab().beginRetest(before);
                var resolved = fixture.tracker().verify(before, capture("GET", "", old.plusSeconds(1))).result();

                fixture.tab().clearAll();
                assertFalse(finish.test(resolved));
                assertTrue(fixture.domains().isEmpty());

                var capturedAgain = capture("GET", "", old.plusSeconds(2), FINDING);
                fixture.tab().onResultAdded(capturedAgain);
                assertFalse(finish.test(resolved));
                assertSame(capturedAgain, fixture.latest(capturedAgain));
            }
        });
    }

    @Test
    void anOlderRetestCannotReplaceANewerConfirmedFinding() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try (Fixture fixture = fixture()) {
                var old = LocalDateTime.now().minusMinutes(1);
                var before = capture("GET", "", old, FINDING);
                fixture.tab().onResultAdded(before);
                var older = fixture.tab().beginRetest(before);
                var newer = fixture.tab().beginRetest(before);
                var oldClean = fixture.tracker().verify(before, capture("GET", "", old.plusSeconds(1))).result();
                var newPositive = fixture.tracker().verify(before, capture("GET", "", old.plusSeconds(2), FINDING)).result();

                assertTrue(newer.test(newPositive));
                assertFalse(older.test(oldClean));
                assertEquals(FindingStatus.OPEN, RetestTracker.recordFor(fixture.latest(before), FINDING).orElseThrow().status());

                var late = fixture.tab().beginRetest(newPositive);
                var newerCapture = capture("GET", "", old.plusSeconds(4), FINDING);
                fixture.tab().onResultAdded(newerCapture);
                var delayed = capture("GET", "", old.plusSeconds(2), FINDING);
                fixture.tab().onResultAdded(delayed);
                assertFalse(late.test(fixture.tracker().verify(newPositive, capture("GET", "", old.plusSeconds(3))).result()));
                assertEquals(FindingStatus.OPEN, RetestTracker.recordFor(fixture.latest(before), FINDING).orElseThrow().status());
            }
        });
    }

    @Test
    void differentPostBodiesPreserveSeparateVerificationHistories() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try (Fixture fixture = fixture()) {
                var old = LocalDateTime.now().minusMinutes(1);
                var first = capture("POST", "mode=fixture-a", old, FINDING);
                fixture.tab().onResultAdded(first);
                var finish = fixture.tab().beginRetest(first);
                var closed = fixture.tracker().verify(first, capture("POST", "mode=fixture-a", old.plusSeconds(1))).result();
                assertTrue(finish.test(closed));

                var second = capture("POST", "mode=fixture-b", old.plusSeconds(2), FINDING);
                fixture.tab().onResultAdded(second);
                assertNotEquals(first.rowKey(), second.rowKey());
                assertEquals(FindingStatus.RESOLVED, RetestTracker.recordFor(fixture.latest(first), FINDING).orElseThrow().status());
                assertTrue(RetestTracker.recordFor(fixture.latest(second), FINDING).isEmpty());

                var recurrence = capture("POST", "mode=fixture-a", old.plusSeconds(3), FINDING);
                fixture.tab().onResultAdded(recurrence);
                assertEquals(FindingStatus.REOPENED, RetestTracker.recordFor(fixture.latest(first), FINDING).orElseThrow().status());
                assertSame(second, fixture.latest(second));
            }
        });
    }

    private static Fixture fixture() {
        var settings = new QuimeraSettings();
        settings.setRestrictToScope(false);
        var rules = new RuleStore(null);
        var engine = new HeaderAnalysisEngine(rules, settings);
        var tracker = new RetestTracker();
        var domains = new ConcurrentHashMap<String, DomainData>();
        var font = new Font(Font.DIALOG, Font.PLAIN, 12);
        var api = stub(MontoyaApi.class, Map.of("userInterface", stub(UserInterface.class, Map.of(
                "currentTheme", Theme.LIGHT, "currentDisplayFont", font, "currentEditorFont", font,
                "createHttpRequestEditor", stub(HttpRequestEditor.class, Map.of("uiComponent", new JPanel())),
                "createHttpResponseEditor", stub(HttpResponseEditor.class, Map.of("uiComponent", new JPanel()))))));
        var tab = new QuimeraTab(api, domains, tracker, new ResultStore(null, null), engine, rules, settings,
                null, null, new SessionInvalidationProbe(api, engine));
        return new Fixture(tab, tracker, domains);
    }

    private static UrlAnalysisResult capture(String method, String requestBody, LocalDateTime capturedAt,
                                             HeaderFinding... findings) {
        var result = new UrlAnalysisResult(URL, HOST, "/sample", List.of(findings), Map.of("Content-Type", "text/html"),
                List.of(), capturedAt);
        result.method = method;
        result.statusCode = 200;
        result.contentLength = 100;
        var body = stub(ByteArray.class, Map.of("getBytes", requestBody.getBytes(StandardCharsets.UTF_8)));
        result.originalRequest = stub(HttpRequest.class, Map.of("url", URL, "method", method, "body", body,
                "headers", List.of(), "bodyToString", requestBody));
        return result;
    }

    private static <T> T stub(Class<T> type, Map<String, ?> values) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (proxy, method, args) -> {
            if (values.containsKey(method.getName())) return values.get(method.getName());
            if (method.getReturnType() == boolean.class) return false;
            if (method.getReturnType() == int.class) return 0;
            return null;
        }));
    }
}
