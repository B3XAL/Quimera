package com.b3xal.headeranalyzer.ui;

import com.b3xal.headeranalyzer.model.UrlAnalysisResult;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;

/** Accepts only the latest in-flight verification for each request in the current project view. */
final class RetestAttempts {
    record Attempt(String row) {}
    private record Pending(Attempt attempt, LocalDateTime latestCapture) {}

    private final Map<String, Pending> pending = new HashMap<>();

    synchronized Attempt begin(UrlAnalysisResult source) {
        Attempt attempt = new Attempt(VerificationRows.key(source));
        pending.put(attempt.row(), new Pending(attempt, source.timestamp));
        return attempt;
    }

    synchronized void observe(UrlAnalysisResult result) {
        String row = VerificationRows.key(result);
        Pending attempt = pending.get(row);
        if (attempt != null && result.timestamp.isAfter(attempt.latestCapture())) {
            pending.put(row, new Pending(attempt.attempt(), result.timestamp));
        }
    }

    synchronized boolean finish(Attempt attempt, UrlAnalysisResult result, UrlAnalysisResult current) {
        Pending started = pending.get(attempt.row());
        if (started == null || started.attempt() != attempt) return false;
        pending.remove(attempt.row());
        return attempt.row().equals(VerificationRows.key(result))
                && !started.latestCapture().isAfter(result.timestamp)
                && (current == null || !current.timestamp.isAfter(result.timestamp));
    }

    synchronized void invalidate() {
        pending.clear();
    }
}
