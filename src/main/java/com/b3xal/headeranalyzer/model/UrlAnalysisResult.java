package com.b3xal.headeranalyzer.model;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.b3xal.headeranalyzer.persistence.ExternalEvidenceArchive;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

public class UrlAnalysisResult {

    private static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public final String url;
    public final String host;
    public final String path;
    public final List<HeaderFinding> findings;
    public final Map<String, String> rawHeaders;
    public final LocalDateTime timestamp;
    public final List<TechFinding> techFindings;
    public List<RetestRecord> retestRecords = List.of();
    private volatile String requestBodyFingerprint;

    /** Full raw HTTP request string (may be null if not captured). */
    public String rawRequest  = null;
    /** Full raw HTTP response string (may be null if not captured). */
    public String rawResponse = null;
    /** HTTP method of the request that produced this result (e.g. "GET"). Null if unknown. */
    public String method = null;
    /** HTTP status code of the response. -1 if unknown. */
    public int statusCode = -1;
    /** Response body length in bytes (matches Burp's own "Length" column). -1 if unknown. */
    public int contentLength = -1;
    /**
     * Non-null when this result came from an active probe (Active header scan) rather than
     * passive/proxy capture, e.g. "OPTIONS probe", "TRACE probe", "HSTS probe".
     */
    public String probeLabel = null;
    /**
     * The exact Montoya request object that produced this result, when available. Retest replays
     * this verbatim (same method/headers/body) rather than a generic fresh GET, so verification
     * happens "against the same query that detected the finding", not a different, looser check.
     */
    public HttpRequest originalRequest = null;
    /** The exact Montoya response object matching originalRequest, for Burp's native response editor. */
    public HttpResponse originalResponse = null;
    /** Exact exchanges produced by a multi-endpoint active validation, in display order. */
    public List<HttpRequestResponse> probeExchanges = List.of();
    /** Human-readable service labels matching {@link #probeExchanges}. */
    public List<String> probeExchangeLabels = List.of();
    /** Compact archived evidence used after reopening when the full exchange was not retained. */
    public String archivedRequestExcerpt = null;
    public String archivedResponseExcerpt = null;
    /** Compact local-archive reference. Full evidence is loaded only when the user requests it. */
    public ExternalEvidenceArchive.ArchiveReference externalEvidenceReference = null;
    /** External equivalents of {@link #probeExchanges}, in the same order. */
    public List<ExternalEvidenceArchive.ArchiveReference> externalProbeEvidenceReferences = List.of();

    public UrlAnalysisResult(String url, String host, String path,
                              List<HeaderFinding> findings,
                              Map<String, String> rawHeaders) {
        this(url, host, path, findings, rawHeaders, List.of());
    }

    public UrlAnalysisResult(String url, String host, String path,
                              List<HeaderFinding> findings,
                              Map<String, String> rawHeaders,
                              List<TechFinding> techFindings) {
        this(url, host, path, findings, rawHeaders, techFindings, LocalDateTime.now());
    }

    /** Used by {@link com.b3xal.headeranalyzer.analyzer.ResultStore} to restore a persisted
     * result with its real original detection time, instead of every reopened project showing
     * every historical finding as if it had just happened. */
    public UrlAnalysisResult(String url, String host, String path,
                              List<HeaderFinding> findings,
                              Map<String, String> rawHeaders,
                              List<TechFinding> techFindings,
                              LocalDateTime timestamp) {
        this.url          = url;
        this.host         = host;
        this.path         = path;
        this.findings     = Collections.unmodifiableList(new ArrayList<>(findings));
        this.rawHeaders   = Collections.unmodifiableMap(new LinkedHashMap<>(rawHeaders));
        this.techFindings = Collections.unmodifiableList(new ArrayList<>(techFindings));
        this.timestamp    = timestamp;
    }

    /** Returns a copy of this result with additional findings appended (used by ActiveHeaderScanner). */
    public UrlAnalysisResult withExtraFindings(List<HeaderFinding> extra) {
        List<HeaderFinding> merged = new ArrayList<>(findings);
        merged.addAll(extra);
        merged.sort(Comparator.comparingInt(f -> f.severity.order));
        UrlAnalysisResult copy = new UrlAnalysisResult(url, host, path, merged, rawHeaders, techFindings, timestamp);
        copy.rawRequest  = this.rawRequest;
        copy.rawResponse = this.rawResponse;
        copy.method          = this.method;
        copy.statusCode      = this.statusCode;
        copy.contentLength   = this.contentLength;
        copy.probeLabel      = this.probeLabel;
        copy.originalRequest  = this.originalRequest;
        copy.originalResponse = this.originalResponse;
        copy.probeExchanges = this.probeExchanges;
        copy.probeExchangeLabels = this.probeExchangeLabels;
        copy.archivedRequestExcerpt = this.archivedRequestExcerpt;
        copy.archivedResponseExcerpt = this.archivedResponseExcerpt;
        copy.externalEvidenceReference = this.externalEvidenceReference;
        copy.externalProbeEvidenceReferences = this.externalProbeEvidenceReferences;
        copy.retestRecords = retestRecords;
        copy.requestBodyFingerprint = requestBodyFingerprint;
        return copy;
    }

    /** Returns a metadata-preserving copy with additional technology inventory. */
    public UrlAnalysisResult withExtraTechnologies(List<TechFinding> extra) {
        if (extra == null || extra.isEmpty()) return this;
        LinkedHashMap<String, TechFinding> merged = new LinkedHashMap<>();
        for (TechFinding tf : techFindings) merged.putIfAbsent(tf.key(), tf);
        for (TechFinding tf : extra) merged.putIfAbsent(tf.key(), tf);
        UrlAnalysisResult copy = new UrlAnalysisResult(url, host, path, findings, rawHeaders,
                new ArrayList<>(merged.values()), timestamp);
        copy.rawRequest = rawRequest;
        copy.rawResponse = rawResponse;
        copy.method = method;
        copy.statusCode = statusCode;
        copy.contentLength = contentLength;
        copy.probeLabel = probeLabel;
        copy.originalRequest = originalRequest;
        copy.originalResponse = originalResponse;
        copy.probeExchanges = probeExchanges;
        copy.probeExchangeLabels = probeExchangeLabels;
        copy.archivedRequestExcerpt = archivedRequestExcerpt;
        copy.archivedResponseExcerpt = archivedResponseExcerpt;
        copy.externalEvidenceReference = externalEvidenceReference;
        copy.externalProbeEvidenceReferences = externalProbeEvidenceReferences;
        copy.retestRecords = retestRecords;
        copy.requestBodyFingerprint = requestBodyFingerprint;
        return copy;
    }

    /** Returns a copy of this result with its findings list replaced wholesale (used when a
     * finding's severity is adjusted in place, e.g. PageSensitivity-driven escalation), as opposed
     * to {@link #withExtraFindings} which only appends. */
    public UrlAnalysisResult withReplacedFindings(List<HeaderFinding> replacement) {
        return copyFindingsAt(replacement, timestamp);
    }

    public UrlAnalysisResult withCaptureTime(LocalDateTime capturedAt) {
        return copyFindingsAt(findings, capturedAt);
    }

    private UrlAnalysisResult copyFindingsAt(List<HeaderFinding> replacement, LocalDateTime capturedAt) {
        List<HeaderFinding> sorted = new ArrayList<>(replacement);
        sorted.sort(Comparator.comparingInt(f -> f.severity.order));
        UrlAnalysisResult copy = new UrlAnalysisResult(url, host, path, sorted, rawHeaders, techFindings, capturedAt);
        copy.rawRequest  = this.rawRequest;
        copy.rawResponse = this.rawResponse;
        copy.method            = this.method;
        copy.statusCode        = this.statusCode;
        copy.contentLength     = this.contentLength;
        copy.probeLabel        = this.probeLabel;
        copy.originalRequest   = this.originalRequest;
        copy.originalResponse  = this.originalResponse;
        copy.probeExchanges    = this.probeExchanges;
        copy.probeExchangeLabels = this.probeExchangeLabels;
        copy.archivedRequestExcerpt = this.archivedRequestExcerpt;
        copy.archivedResponseExcerpt = this.archivedResponseExcerpt;
        copy.externalEvidenceReference = this.externalEvidenceReference;
        copy.externalProbeEvidenceReferences = this.externalProbeEvidenceReferences;
        copy.retestRecords = retestRecords;
        copy.requestBodyFingerprint = requestBodyFingerprint;
        return copy;
    }

    public Severity getWorstSeverity() {
        return findings.stream()
                .map(f -> f.severity)
                .min(Comparator.comparingInt(s -> s.order))
                .orElse(Severity.INFORMATION);
    }

    public String getTimestampStr() {
        return timestamp.format(FMT);
    }

    public long countBySeverity(Severity s) {
        return findings.stream().filter(f -> f.severity == s).count();
    }

    /**
     * Identity key used for in-place row storage (DomainData / Logger). Repeated passive GETs to
     * the same path collapse into one row (matches prior behaviour); active probes and non-GET
     * methods get their own row instead of silently overwriting the passive capture for that path.
     */
    public String rowKey() {
        StringBuilder sb = new StringBuilder(path);
        if (method != null && !method.equalsIgnoreCase("GET")) sb.append(" {").append(method).append('}');
        if (probeLabel != null) sb.append(" [").append(probeLabel).append(']');
        String fingerprint = requestBodyFingerprint();
        if (!fingerprint.isEmpty()) sb.append(" [body:").append(fingerprint).append(']');
        return sb.toString();
    }
    /** Request bodies distinguish form and API submissions sent to the same URL. */
    public String requestBodyFingerprint() {
        if (probeLabel != null || method == null || "GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method)) {
            return "";
        }
        String fingerprint = requestBodyFingerprint;
        if (fingerprint == null && originalRequest != null) {
            var requestBody = originalRequest.body();
            if (requestBody == null) return "";
            byte[] body = requestBody.getBytes();
            if (body.length == 0) {
                fingerprint = "";
            } else {
                try {
                    fingerprint = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(body));
                } catch (NoSuchAlgorithmException unavailable) {
                    throw new IllegalStateException(unavailable);
                }
            }
            requestBodyFingerprint = fingerprint;
        }
        return Objects.toString(fingerprint, "");
    }

    public void restoreRequestBodyFingerprint(String fingerprint) {
        if (fingerprint != null && fingerprint.matches("[a-f0-9]{64}")) requestBodyFingerprint = fingerprint;
    }

}
