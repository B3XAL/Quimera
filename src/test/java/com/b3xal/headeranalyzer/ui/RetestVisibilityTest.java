package com.b3xal.headeranalyzer.ui;

import com.b3xal.headeranalyzer.analyzer.RetestTracker;
import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.model.Confidence;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.Severity;
import com.b3xal.headeranalyzer.model.UrlAnalysisResult;
import org.junit.jupiter.api.Test;

import javax.swing.JButton;
import javax.swing.JTable;
import javax.swing.JToggleButton;
import javax.swing.SwingUtilities;
import javax.swing.event.TableModelEvent;
import java.awt.Component;
import java.awt.Container;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.HashSet;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RetestVisibilityTest {

    @Test
    void historicalAdvisoryRendersTheOriginalExchangeExcerpt() {
        var history = new com.b3xal.headeranalyzer.model.RetestRecord.OriginalEvidence(
                LocalDateTime.of(2026, 1, 15, 12, 0), 200, "GET /sample HTTP/1.1", "Original body with fixture value");
        String rendered = DetailPanel.historicalEvidenceText(history);
        assertTrue(rendered.contains("ORIGINAL EVIDENCE"));
        assertTrue(rendered.contains("Original body with fixture value"));
        assertFalse(rendered.contains("401"));
    }

    @Test
    void credentialGroupsShowTheirOwnVerificationWhenFindingsShareATitle() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            var cookies = new CookiePanel(new QuimeraSettings());
            HeaderFinding open = new HeaderFinding("Synthetic credential disclosure", "(response body)", "fixture-a",
                    "Synthetic description", "Original synthetic evidence A", Severity.LOW,
                    Confidence.CERTAIN, HeaderFinding.Category.AUTH);
            HeaderFinding fixed = new HeaderFinding(open.issueName, open.headerName, "fixture-b",
                    "Synthetic description", "Original synthetic evidence B", Severity.LOW,
                    Confidence.CERTAIN, HeaderFinding.Category.AUTH);
            var before = capture("/account", Map.of(), open, fixed);
            var fresh = capture("/account", Map.of(), open);
            var verified = new RetestTracker().verify(before, fresh).result();
            cookies.addOrUpdateRow(RetestTracker.display(verified, true));

            var selected = new AtomicReference<HeaderFinding>();
            cookies.setOnRowSelected((result, header, issue, request, finding) -> selected.set(finding));
            JTable groups = table(cookies, "Kind");
            JTable requests = table(cookies, "Verification");
            assertEquals(2, groups.getRowCount());
            Set<String> seen = new HashSet<>();
            for (int row = 0; row < groups.getRowCount(); row++) {
                groups.setRowSelectionInterval(row, row);
                HeaderFinding current = selected.get();
                seen.add(current.headerValue);
                String state = requests.getModel().getValueAt(0, 5).toString();
                assertTrue(state.startsWith(current == open ? "Open" : "Resolved"), state);
            }
            assertEquals(Set.of(open.headerValue, fixed.headerValue), seen);
        });
    }

    @Test
    void resolvedRequestDisappearsWithoutDroppingTheOtherRequestInItsGroup() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            var logger = new LoggerPanel(null, null, new QuimeraSettings());
            HeaderFinding finding = new HeaderFinding("Synthetic missing header", "X-Example-Policy", null,
                    "Synthetic description", "Original synthetic evidence", Severity.LOW,
                    Confidence.CERTAIN, HeaderFinding.Category.SECURITY_MISSING);
            var baseline = capture("/account", Map.of(), finding);
            var fresh = capture("/account", Map.of("X-Example-Policy", "enabled"));
            var resolved = new RetestTracker().verify(baseline, fresh).result();
            var other = capture("/profile", Map.of(), finding);
            JTable group = table(logger, "Issue");
            JTable requests = table(logger, "Verification");
            assertFalse(logger.showResolvedToggle().isSelected());

            logger.addOrUpdateRow(RetestTracker.display(resolved, false));
            logger.addOrUpdateRow(other);
            assertEquals(1, group.getRowCount());
            assertEquals(1, group.getModel().getValueAt(0, 3));
            group.setRowSelectionInterval(0, 0);
            assertEquals(1, requests.getRowCount());

            var changed = Map.of(VerificationRows.key(resolved), resolved);
            logger.updateVerificationRows(changed, observation ->
                    RetestTracker.display(RetestTracker.withCurrentHistory(observation, resolved), true));
            assertEquals(2, group.getModel().getValueAt(0, 3));
            assertEquals(2, requests.getRowCount());
            assertTrue(java.util.stream.IntStream.range(0, requests.getRowCount())
                    .anyMatch(row -> requests.getModel().getValueAt(row, 5).toString().startsWith("Resolved")));
            assertEquals(0, group.getSelectedRow());

            logger.updateVerificationRows(changed, observation ->
                    RetestTracker.display(RetestTracker.withCurrentHistory(observation, resolved), false));
            assertEquals(1, group.getModel().getValueAt(0, 3));
            assertEquals(1, requests.getRowCount());
            assertEquals("/profile", requests.getModel().getValueAt(0, 1));

            var reappeared = capture("/account", Map.of(), finding);
            new RetestTracker().observe(resolved, reappeared);
            logger.addOrUpdateRow(RetestTracker.display(reappeared, false));
            assertEquals(2, group.getModel().getValueAt(0, 3));
            assertEquals(2, requests.getRowCount());
            assertTrue(java.util.stream.IntStream.range(0, requests.getRowCount())
                    .anyMatch(row -> requests.getModel().getValueAt(row, 5).toString().startsWith("Reopened")));
        });
    }

    @Test
    void cookieHistoryCanShowTheOriginalIssueAfterTheCookieWasCorrected() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            var cookies = new CookiePanel(new QuimeraSettings());
            String initial = "sid=fixture-original; Path=/";
            HeaderFinding finding = new HeaderFinding("Cookie missing Secure: sid", "Set-Cookie", initial,
                    "Synthetic description", "Original synthetic evidence", Severity.LOW,
                    Confidence.CERTAIN, HeaderFinding.Category.COOKIE);
            var baseline = capture("/session", Map.of("Set-Cookie", initial), finding);
            var fresh = capture("/session", Map.of("Set-Cookie", "sid=fixture-rotated; Path=/; Secure"));
            var resolved = new RetestTracker().verify(baseline, fresh).result();
            JTable group = table(cookies, "Kind");
            JTable requests = table(cookies, "Verification");
            assertFalse(cookies.showResolvedToggle().isSelected());

            cookies.addOrUpdateRow(RetestTracker.display(resolved, false));
            assertEquals(0, group.getRowCount());

            var changed = Map.of(VerificationRows.key(resolved), resolved);
            cookies.updateVerificationRows(changed, observation ->
                    RetestTracker.display(RetestTracker.withCurrentHistory(observation, resolved), true));
            assertEquals(1, group.getRowCount());
            group.setRowSelectionInterval(0, 0);
            assertTrue(requests.getModel().getValueAt(0, 5).toString().startsWith("Resolved"));

            cookies.updateVerificationRows(changed, observation ->
                    RetestTracker.display(RetestTracker.withCurrentHistory(observation, resolved), false));
            assertEquals(0, group.getRowCount());
        });
    }

    @Test
    void togglePresentationMatchesAutoActiveScanInBothStates() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            var auto = new JButton();
            var history = new JToggleButton();
            for (boolean on : List.of(false, true)) {
                QuimeraTab.styleStatusToggle(auto, "Auto Active Scan", on);
                QuimeraTab.styleStatusToggle(history, "Show resolved", on);
                assertEquals(on ? "Show resolved: ON" : "Show resolved: OFF", history.getText());
                assertEquals(auto.getBackground(), history.getBackground());
                assertEquals(auto.getForeground(), history.getForeground());
                assertEquals(on, history.isOpaque());
                assertTrue(history.isRolloverEnabled());
            }
        });
    }

    @Test
    void hidingAResolvedCookieUsesTheRemainingRequestsSeverityAndFlags() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            var cookies = new CookiePanel(new QuimeraSettings());
            String highValue = "sid=fixture-primary; Path=/";
            HeaderFinding high = new HeaderFinding("Synthetic high cookie finding", "Set-Cookie", highValue,
                    "Synthetic description", "Original synthetic evidence", Severity.HIGH,
                    Confidence.CERTAIN, HeaderFinding.Category.COOKIE);
            String lowValue = "sid=fixture-secondary; Path=/; Secure";
            HeaderFinding low = new HeaderFinding("Synthetic low cookie finding", "Set-Cookie", lowValue,
                    "Synthetic description", "Original synthetic evidence", Severity.LOW,
                    Confidence.CERTAIN, HeaderFinding.Category.COOKIE);
            var before = capture("/first", Map.of("Set-Cookie", highValue), high);
            var other = capture("/second", Map.of("Set-Cookie", lowValue), low);
            var clean = capture("/first", Map.of("Set-Cookie", "sid=fixture-verified; Path=/; Secure; HttpOnly"));
            cookies.addOrUpdateRow(other);
            cookies.addOrUpdateRow(before);
            JTable group = table(cookies, "Kind");
            assertEquals(Severity.HIGH, group.getModel().getValueAt(0, 0));

            var resolved = new RetestTracker().verify(before, clean).result();
            cookies.updateVerificationRows(Map.of(VerificationRows.key(resolved), resolved), observation ->
                    RetestTracker.display(RetestTracker.withCurrentHistory(observation, resolved), false));

            assertEquals(Severity.LOW, group.getModel().getValueAt(0, 0));
            assertEquals("Secure -HttpOnly -SameSite", group.getModel().getValueAt(0, 4));
            assertEquals(1, group.getModel().getValueAt(0, 5));
        });
    }

    @Test
    void changingTheVerificationViewDoesNotRebuildUnrelatedGroups() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            var logger = new LoggerPanel(null, null, new QuimeraSettings());
            for (int i = 0; i < 1000; i++) {
                logger.addOrUpdateRow(capture("/sample/" + i, Map.of(), header("Policy " + i)));
            }
            var before = capture("/account", Map.of(), header("Other policy"));
            var after = capture("/account", Map.of("X-Example-Policy", "enabled"));
            var resolved = new RetestTracker().verify(before, after).result();
            List<TableModelEvent> events = new ArrayList<>();
            JTable group = table(logger, "Issue");
            group.getModel().addTableModelListener(events::add);

            logger.updateVerificationRows(Map.of(VerificationRows.key(resolved), resolved), observation ->
                    RetestTracker.display(RetestTracker.withCurrentHistory(observation, resolved), true));

            assertEquals(1001, group.getRowCount());
            assertEquals(1, events.size());
            assertEquals(TableModelEvent.INSERT, events.getFirst().getType());
            assertEquals(1000, events.getFirst().getFirstRow());
        });
    }

    private static HeaderFinding header(String title) {
        return new HeaderFinding(title, "X-Example-Policy", null, "Synthetic description", "Original synthetic evidence",
                Severity.LOW, Confidence.CERTAIN, HeaderFinding.Category.SECURITY_MISSING);
    }

    private static UrlAnalysisResult capture(String path, Map<String, String> headers, HeaderFinding... findings) {
        var result = new UrlAnalysisResult("https://example.test" + path, "example.test", path, List.of(findings), headers);
        result.method = "GET";
        result.statusCode = 200;
        result.contentLength = 100;
        return result;
    }

    private static JTable table(Container root, String column) {
        List<JTable> tables = new ArrayList<>();
        collectTables(root, tables);
        return tables.stream().filter(table -> Collections.list(table.getColumnModel().getColumns()).stream()
                        .anyMatch(modelColumn -> column.equals(modelColumn.getHeaderValue())))
                .findFirst().orElseThrow();
    }

    private static void collectTables(Container root, List<JTable> tables) {
        for (Component child : root.getComponents()) {
            if (child instanceof JTable table) tables.add(table);
            if (child instanceof Container container) collectTables(container, tables);
        }
    }
}
