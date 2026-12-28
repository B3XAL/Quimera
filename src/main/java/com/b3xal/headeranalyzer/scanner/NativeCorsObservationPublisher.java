package com.b3xal.headeranalyzer.scanner;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.b3xal.headeranalyzer.analyzer.HeaderAnalysisEngine;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.UrlAnalysisResult;
import com.b3xal.headeranalyzer.util.SafeLogging;

import java.net.URI;
import java.util.Locale;
import java.util.Objects;

import static burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue;

/** Publishes CORS evidence already present in captured HTTP traffic. */
public final class NativeCorsObservationPublisher {
    private NativeCorsObservationPublisher() {}

    static boolean isObservation(HeaderFinding finding) {
        return finding.category == HeaderFinding.Category.SECURITY_MISCONFIGURED
                && "Access-Control-Allow-Origin".equalsIgnoreCase(finding.headerName)
                && finding.issueName != null
                && (finding.issueName.startsWith(HeaderAnalysisEngine.HTTP_CORS_OBSERVATION_PREFIX)
                    || finding.issueName.startsWith(HeaderAnalysisEngine.HTTP_SAME_DOMAIN_CORS_OBSERVATION_PREFIX));
    }

    static boolean first(String url, HeaderFinding finding) {
        return NativeIssueDeduplicator.first(endpointKey(url), nativeTitle(finding));
    }

    static String nativeTitle(HeaderFinding finding) {
        // The origin is the policy identity. Inventory context can improve between captures.
        // Keep the entire origin so Burp consolidation can distinguish long sibling hostnames.
        return "Credentialed CORS accepts HTTP origin: " + Objects.toString(finding.headerValue, "").trim();
    }

    static void publishOnce(String url, HeaderFinding finding, Runnable publish) {
        if (!first(url, finding)) return;
        boolean published = false;
        try {
            publish.run();
            published = true;
        } finally {
            if (!published) NativeIssueDeduplicator.release(endpointKey(url), nativeTitle(finding));
        }
    }

    private static String endpointKey(String url) {
        try {
            URI uri = URI.create(url);
            if (uri.getScheme() == null || uri.getHost() == null) return url;
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            int port = uri.getPort();
            int defaultPort = "https".equals(scheme) ? 443 : 80;
            String path = uri.getRawPath();
            return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT)
                    + (port == -1 || port == defaultPort ? "" : ":" + port)
                    + (path == null || path.isEmpty() ? "/" : path)
                    + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());
        } catch (IllegalArgumentException ignored) {
            return url;
        }
    }

    public static void publish(MontoyaApi api, UrlAnalysisResult result, HttpRequestResponse evidence) {
        String affectedUrl = evidence != null && evidence.request() != null
                ? evidence.request().url() : NativeProbeIssuePublisher.affectedUrl(result);
        for (HeaderFinding finding : result.findings) {
            if (!isObservation(finding)) continue;
            try {
                publishOnce(affectedUrl, finding, () -> api.siteMap().add(issue(affectedUrl, finding, evidence)));
            } catch (Exception ex) {
                SafeLogging.error(api, "[Quimera] native CORS observation issue error: " + ex.getMessage());
            }
        }
    }

    static AuditIssue issue(String url, HeaderFinding finding, HttpRequestResponse evidence) {
        return auditIssue(nativeTitle(finding), IssueFormatting.buildDetail(finding, IssueFormatting.SOURCE_HTTP),
                IssueFormatting.buildRemediation(finding), url,
                finding.severity.burpSeverity, finding.confidence.burpConfidence,
                "Observed in captured HTTP traffic.", null, finding.severity.burpSeverity,
                NativeEvidenceMarker.mark(evidence, finding));
    }
}
