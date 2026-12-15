package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.model.FindingStatus;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.RetestRecord;
import com.b3xal.headeranalyzer.model.UrlAnalysisResult;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/** Compares captured evidence and carries verification state across observations of a request. */
public class RetestTracker {

    public record Verification(UrlAnalysisResult result, String summary) {}

    private record FindingKey(String issue, String header, HeaderFinding.Category category,
                              boolean custom, Object value) {}

    public Verification verify(UrlAnalysisResult before, UrlAnalysisResult fresh) {
        return verify(before, fresh, ignored -> null);
    }

    public Verification verify(UrlAnalysisResult before, UrlAnalysisResult fresh,
                               Function<HeaderFinding, String> unavailableCheck) {
        String requestIssue = requestIssue(before, fresh);
        boolean observedExchange = requestIssue == null;
        var evidence = new RetestEvidence(before, fresh, requestIssue);
        Map<FindingKey, HeaderFinding> present = observedExchange ? findings(fresh, fresh.findings) : Map.of();
        Map<FindingKey, RetestRecord> records = records(before);
        Map<FindingKey, HeaderFinding> previous = findings(before, before.findings);
        for (RetestRecord record : before.retestRecords) previous.putIfAbsent(key(before, record.finding()), record.finding());
        LocalDateTime now = observedExchange ? fresh.timestamp : LocalDateTime.now();
        int responseStatus = fresh == null ? -1 : fresh.statusCode;
        int confirmed = 0, resolved = 0, inconclusive = 0;
        String firstIssue = null;
        RetestRecord.OriginalEvidence originalExchange = null;

        for (var entry : previous.entrySet()) {
            FindingKey key = entry.getKey();
            HeaderFinding original = entry.getValue();
            HeaderFinding observed = present.get(key);
            RetestRecord prior = records.get(key);
            FindingStatus oldStatus = prior == null ? FindingStatus.OPEN : prior.status();
            LocalDateTime resolvedAt = prior == null ? null : prior.resolvedAt();
            if (observed != null) {
                FindingStatus status = oldStatus == FindingStatus.RESOLVED ? FindingStatus.REOPENED : oldStatus;
                records.put(key, new RetestRecord(observed, status, now, resolvedAt, responseStatus, null, null));
                confirmed++;
                continue;
            }

            RetestRecord.OriginalEvidence originalEvidence = prior == null ? null : prior.originalEvidence();
            String issue = evidence.absenceIssue(original, originalEvidence);
            if (issue == null && stillAllowsPassiveCorsOrigin(fresh, original)) {
                issue = "The response still allows the original CORS origin with credentials";
            }
            if (issue == null) issue = unavailableCheck.apply(original);
            if (originalEvidence == null) {
                if (originalExchange == null) originalExchange = originalEvidence(before);
                originalEvidence = originalExchange;
            }
            if (issue != null) {
                records.put(key, new RetestRecord(original, oldStatus, now, resolvedAt, responseStatus,
                        issue, prior == null ? null : prior.verificationEvidence(), originalEvidence));
                if (firstIssue == null) firstIssue = issue;
                inconclusive++;
                continue;
            }

            records.put(key, new RetestRecord(original, FindingStatus.RESOLVED, now,
                    oldStatus == FindingStatus.RESOLVED && resolvedAt != null ? resolvedAt : now, responseStatus, null,
                    resolutionEvidence(fresh, original), originalEvidence));
            confirmed++;
            if (oldStatus != FindingStatus.RESOLVED) resolved++;
        }
        UrlAnalysisResult result = confirmed > 0 || previous.isEmpty() && evidence.responseIssue() == null
                ? fresh : before.withReplacedFindings(before.findings);
        result.retestRecords = List.copyOf(records.values());
        if (confirmed == 0 && (firstIssue != null || evidence.responseIssue() != null)) {
            return new Verification(result, "Retest inconclusive · "
                    + Objects.toString(firstIssue, evidence.responseIssue()));
        }
        int open = display(result, false).findings.size();
        String summary = "Retest complete · " + resolved + " resolved · " + open + " open";
        if (inconclusive > 0) summary += " · " + inconclusive + " inconclusive";
        return new Verification(result, summary);
    }

    /** Passive evidence may reopen a matching finding, but only explicit verification closes one. */
    public void observe(UrlAnalysisResult previous, UrlAnalysisResult current) {
        if (previous == null || previous.retestRecords.isEmpty() || !sameRequest(previous, current)) return;
        Map<FindingKey, HeaderFinding> present = findings(current, current.findings);
        List<RetestRecord> records = new ArrayList<>();
        for (RetestRecord record : previous.retestRecords) {
            HeaderFinding observed = present.get(key(previous, record.finding()));
            if (observed != null && record.status() == FindingStatus.RESOLVED
                    && hasObservation(current)
                    && !current.timestamp.isBefore(record.checkedAt())) {
                records.add(new RetestRecord(observed, FindingStatus.REOPENED, current.timestamp,
                        record.resolvedAt(), current.statusCode, null, null));
            } else {
                records.add(record);
            }
        }
        current.retestRecords = List.copyOf(records);
    }

    public static UrlAnalysisResult withCurrentHistory(UrlAnalysisResult observation, UrlAnalysisResult latest) {
        if (latest == null || observation == latest || observation.retestRecords == latest.retestRecords
                || latest.retestRecords.isEmpty() || !sameRequest(observation, latest)) return observation;
        UrlAnalysisResult copy = observation.withReplacedFindings(observation.findings);
        copy.retestRecords = latest.retestRecords;
        return copy;
    }

    public static UrlAnalysisResult display(UrlAnalysisResult result, boolean showResolved) {
        if (result.retestRecords.isEmpty()) return result;
        Map<FindingKey, RetestRecord> records = records(result);
        List<HeaderFinding> visible = new ArrayList<>();
        for (HeaderFinding finding : result.findings) {
            RetestRecord record = records.get(key(result, finding));
            if (record == null || record.status() != FindingStatus.RESOLVED || showResolved) visible.add(finding);
        }
        Map<FindingKey, HeaderFinding> present = findings(result, visible);
        for (RetestRecord record : result.retestRecords) {
            if (record.status() == FindingStatus.RESOLVED && !showResolved) continue;
            if (present.putIfAbsent(key(result, record.finding()), record.finding()) == null) visible.add(record.finding());
        }
        return result.withReplacedFindings(visible);
    }

    public static Optional<RetestRecord> recordFor(UrlAnalysisResult result, HeaderFinding finding) {
        if (finding == null || result.retestRecords.isEmpty()) return Optional.empty();
        FindingKey identity = key(result, finding);
        return result.retestRecords.stream().filter(record -> key(result, record.finding()).equals(identity)).findFirst();
    }

    public static boolean sameFinding(UrlAnalysisResult result, HeaderFinding first, HeaderFinding second) {
        return first != null && second != null && key(result, first).equals(key(result, second));
    }

    public static String summaryFor(UrlAnalysisResult result, String header, String issue) {
        if (header == null || issue == null || result.retestRecords.isEmpty()) return "";
        for (HeaderFinding finding : result.findings) {
            if (header.equalsIgnoreCase(finding.headerName) && issue.equals(finding.issueName)) {
                return recordFor(result, finding).map(RetestRecord::statusSummary).orElse("");
            }
        }
        return "";
    }

    private static FindingKey key(UrlAnalysisResult result, HeaderFinding finding) {
        String corsOrigin = HeaderAnalysisEngine.passiveHttpCorsOrigin(finding);
        if (corsOrigin != null) {
            // The inventory changes the explanation, while the approved origin identifies the policy.
            return new FindingKey(HeaderAnalysisEngine.HTTP_CORS_OBSERVATION_PREFIX + corsOrigin,
                    "access-control-allow-origin", finding.category, false, null);
        }
        Object value = switch (finding.category) {
            case AUTH, STORAGE -> finding.headerValue;
            case COOKIE -> "Set-Cookie".equalsIgnoreCase(finding.headerName)
                    ? Objects.requireNonNullElse(RetestEvidence.cookieScope(result, finding.headerValue),
                    Objects.toString(finding.headerValue, "")) : null;
            default -> null;
        };
        return new FindingKey(finding.issueName, finding.headerName.toLowerCase(Locale.ROOT),
                finding.category, finding.isUserDefined(), value);
    }

    private static boolean stillAllowsPassiveCorsOrigin(UrlAnalysisResult fresh, HeaderFinding finding) {
        return HeaderAnalysisEngine.allowsCredentialedCorsOrigin(fresh.rawHeaders,
                HeaderAnalysisEngine.passiveHttpCorsOrigin(finding));
    }

    private static Map<FindingKey, RetestRecord> records(UrlAnalysisResult result) {
        Map<FindingKey, RetestRecord> records = new LinkedHashMap<>();
        for (RetestRecord record : result.retestRecords) records.put(key(result, record.finding()), record);
        return records;
    }

    private static Map<FindingKey, HeaderFinding> findings(UrlAnalysisResult result, List<HeaderFinding> findings) {
        Map<FindingKey, HeaderFinding> byKey = new LinkedHashMap<>();
        for (HeaderFinding finding : findings) byKey.putIfAbsent(key(result, finding), finding);
        return byKey;
    }

    private static boolean sameResource(UrlAnalysisResult before, UrlAnalysisResult fresh) {
        return before.url.equals(fresh.url) && before.host.equals(fresh.host) && before.rowKey().equals(fresh.rowKey());
    }

    private static boolean sameRequest(UrlAnalysisResult before, UrlAnalysisResult fresh) {
        if (!sameResource(before, fresh)) return false;
        if ("browser".equals(before.probeLabel)) return true;
        if (before.originalRequest == null || fresh.originalRequest == null) return true;
        return before.originalRequest.url().equals(fresh.originalRequest.url())
                && before.originalRequest.method().equalsIgnoreCase(fresh.originalRequest.method())
                && Arrays.equals(before.originalRequest.body().getBytes(), fresh.originalRequest.body().getBytes());
    }

    private static String requestIssue(UrlAnalysisResult before, UrlAnalysisResult fresh) {
        if (fresh == null) {
            return before.probeLabel == null ? "No usable response" : "No comparable verification evidence";
        }
        // Some already supported probes produce a new marker in the evidence exchange.
        // Match positive results by the probe row and finding identity, not by the marker.
        boolean same = before.probeLabel == null ? sameRequest(before, fresh) : sameResource(before, fresh);
        if (!same) return "The request or resource changed";
        return hasObservation(fresh) ? null : "No usable response";
    }

    private static boolean hasObservation(UrlAnalysisResult result) {
        return "browser".equals(result.probeLabel) || result.statusCode >= 200 && result.statusCode < 600;
    }

    private static String resolutionEvidence(UrlAnalysisResult fresh, HeaderFinding finding) {
        String evidence = Objects.toString(fresh.method, "Request") + " returned HTTP " + fresh.statusCode
                + (RetestEvidence.mime(fresh).isBlank() ? "" : " (" + RetestEvidence.mime(fresh) + ")")
                + ". The finding was absent from the comparable response.";
        if (finding.headerName.startsWith("(") || finding.category == HeaderFinding.Category.AUTH
                || finding.category == HeaderFinding.Category.COOKIE) return evidence;
        String value = HeaderReportContext.get(fresh.rawHeaders, finding.headerName);
        if (value.isBlank()) return evidence;
        return evidence + "\n" + finding.headerName + ": " + value.substring(0, Math.min(value.length(), 512));
    }

    private static RetestRecord.OriginalEvidence originalEvidence(UrlAnalysisResult result) {
        return new RetestRecord.OriginalEvidence(result.timestamp, result.statusCode,
                excerpt(Objects.toString(result.archivedRequestExcerpt, result.rawRequest), 2_048),
                excerpt(Objects.toString(result.archivedResponseExcerpt, result.rawResponse), 4_096),
                RetestEvidence.responseContext(result));
    }

    private static String excerpt(String value, int limit) {
        return value != null && value.length() > limit ? value.substring(0, limit) + "\n[excerpt truncated]" : value;
    }

}
