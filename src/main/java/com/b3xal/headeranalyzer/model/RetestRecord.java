package com.b3xal.headeranalyzer.model;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Map;

/** Latest verification of an individual finding, with the original finding evidence. */
public record RetestRecord(HeaderFinding finding, FindingStatus status, LocalDateTime checkedAt,
                           LocalDateTime resolvedAt, int responseStatus, String inconclusiveReason,
                           String verificationEvidence, OriginalEvidence originalEvidence) {

    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    public record OriginalEvidence(LocalDateTime capturedAt, int statusCode, String requestExcerpt,
                                   String responseExcerpt, ResponseContext responseContext) {
        public OriginalEvidence(LocalDateTime capturedAt, int statusCode, String requestExcerpt, String responseExcerpt) {
            this(capturedAt, statusCode, requestExcerpt, responseExcerpt, null);
        }
    }

    public record ResponseContext(Map<String, String> headers, boolean passwordInput) {
        public ResponseContext {
            headers = Map.copyOf(headers);
        }
    }

    public RetestRecord(HeaderFinding finding, FindingStatus status, LocalDateTime checkedAt,
                        LocalDateTime resolvedAt, int responseStatus, String inconclusiveReason,
                        String verificationEvidence) {
        this(finding, status, checkedAt, resolvedAt, responseStatus, inconclusiveReason, verificationEvidence, null);
    }

    public String statusSummary() {
        if (inconclusiveReason != null) {
            String previous = status == FindingStatus.RESOLVED && resolvedAt != null
                    ? "Resolved · " + resolvedAt.format(DATE) + " · " : "";
            return previous + "Retest inconclusive · " + inconclusiveReason + " · " + checkedAt.format(DATE);
        }
        return status.label + " · " + checkedAt.format(DATE)
                + (responseStatus > 0 ? " · HTTP " + responseStatus : "");
    }
}
