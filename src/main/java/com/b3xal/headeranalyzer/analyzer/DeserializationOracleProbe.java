package com.b3xal.headeranalyzer.analyzer;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.CollaboratorClient;
import burp.api.montoya.collaborator.CollaboratorPayload;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.collaborator.InteractionFilter;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.b3xal.headeranalyzer.deser.JavaUrlDnsBuilder;
import com.b3xal.headeranalyzer.deser.PayloadEncoder;
import com.b3xal.headeranalyzer.model.Confidence;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.HeaderFinding.Category;
import com.b3xal.headeranalyzer.model.Severity;
import com.b3xal.headeranalyzer.model.UrlAnalysisResult;
import com.b3xal.headeranalyzer.util.SafeLogging;
import com.b3xal.headeranalyzer.util.ThrottledRequestSender;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Active, no-RCE confirmation for a passively detected Java-serialized cookie: replays the
 * original request with the cookie swapped for a "URLDNS" payload ({@link JavaUrlDnsBuilder}, pure
 * JDK, no gadget library) pointed at a fresh Burp Collaborator subdomain, waits for Collaborator
 * propagation, then checks whether that exact subdomain was resolved. A hit proves the server
 * handed our bytes to an unfiltered {@code ObjectInputStream}, nothing more: there is no
 * reachable gadget class, so no command ever runs. That is deliberately the ONLY thing this class
 * does automatically; the real exploitation chains (PHP/Ruby/Java RCE, all of which execute a real
 * command even for a benign {@code nslookup} check) stay manual-only, behind the rCeChAiN
 * exploitation dialog opened from a Cookies &amp; Auth finding.
 *
 * Opt-in ({@link com.b3xal.headeranalyzer.config.QuimeraSettings#isDeserializationOracleEnabled()}),
 * same convention as {@link JwtActiveProbe} / {@code SessionInvalidationProbe}: enabled by default
 * as part of Auto Active Scan, independently removable.
 */
public final class DeserializationOracleProbe {

    private static final String LABEL = "Deserialization oracle (URLDNS, Java)";
    private static final String JAVA_FORMAT = "Java Object Serialization";

    // Collaborator interactions can arrive a few seconds after the triggering request returns
    // (DNS propagation + Burp's own polling interval), so a single immediate check after send()
    // would under-report. This wait is a pragmatic bound, not a guarantee: a negative result here
    // means "no interaction arrived within the window", not proof the server isn't vulnerable,
    // same caveat every timing/OOB-based check in Quimera already carries.
    private static final long COLLABORATOR_WAIT_MILLIS = 6_000L;

    public static final String MARKER_HEADER = "X-Quimera-Deser-Oracle-Probe";

    private final MontoyaApi api;
    private final HeaderAnalysisEngine engine;
    private final ThrottledRequestSender sender;
    private CollaboratorClient client;

    public DeserializationOracleProbe(MontoyaApi api, HeaderAnalysisEngine engine) {
        this.api    = api;
        this.engine = engine;
        this.sender = new ThrottledRequestSender(api, "Quimera - Deserialization oracle");
    }

    /** Called from {@code QuimeraHttpHandler.shutdown()} on extension unload/reload. */
    public void shutdown() {
        sender.shutdown();
    }

    private CollaboratorClient client() {
        if (client == null) client = api.collaborator().createClient();
        return client;
    }

    /**
     * Runs the oracle for one passively detected serialized-cookie finding. Returns {@code null}
     * (no noise) unless the finding is Java-format, the cookie name can be located in the
     * original request, this JVM permits the reflective trick {@link JavaUrlDnsBuilder} needs, and
     * a matching Collaborator interaction actually arrives in the wait window.
     *
     * @param template the exact original request that carried the detected cookie
     * @param finding  a finding satisfying {@link SerializedCookieAnalyzer#isSerializedCookieFinding}
     */
    public UrlAnalysisResult probe(String url, HttpRequest template, HeaderFinding finding) {
        if (template == null || finding == null) return null;
        SerializedCookieAnalyzer.FindingInfo info = SerializedCookieAnalyzer.parseFinding(finding);
        if (info == null || !JAVA_FORMAT.equals(info.format())) return null;

        List<String> layers = SerializedCookieAnalyzer.extract(finding.headerValue).stream()
                .filter(e -> JAVA_FORMAT.equals(e.format()))
                .findFirst()
                .map(SerializedCookieAnalyzer.Evidence::layers)
                .orElse(null);
        if (layers == null) return null;

        CollaboratorPayload payload = client().generatePayload();
        String host = payload.toString();
        byte[] raw = JavaUrlDnsBuilder.build(host);
        if (raw == null) {
            SafeLogging.error(api, "[Quimera] Deserialization oracle unavailable on this JVM (reflective hashCode reset denied)");
            return null;
        }
        String forgedValue = PayloadEncoder.wrapLikeOriginal(raw, layers);

        HttpRequest forged = withCookie(template, info.cookieName(), forgedValue);
        HttpRequestResponse rr = safeSend(forged);
        if (rr == null || rr.response() == null) return null;

        try {
            Thread.sleep(COLLABORATOR_WAIT_MILLIS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return null;
        }

        List<Interaction> hits = client().getInteractions(
                InteractionFilter.interactionIdFilter(payload.id().toString()));
        if (hits.isEmpty()) return null;

        HeaderFinding oracleFinding = oracleFinding(info, hits.size());
        Map<String, String> headerMap = collectHeaders(rr);
        UrlAnalysisResult result = engine.analyze(url, headerMap, rr.response().statusCode(),
                rr.response().bodyToString(), rr.request().method());
        result.rawRequest      = safeToString(rr.request());
        result.rawResponse     = safeToString(rr.response());
        result.method          = rr.request().method();
        result.statusCode      = rr.response().statusCode();
        result.contentLength   = rr.response().body().length();
        result.probeLabel      = LABEL;
        result.originalRequest = rr.request();
        result.originalResponse = rr.response();
        return result.withExtraFindings(List.of(oracleFinding));
    }

    private static HttpRequest withCookie(HttpRequest template, String cookieName, String newValue) {
        HttpRequest marked = template.withUpdatedHeader(MARKER_HEADER, "1");
        var cookieHeader = marked.header("Cookie");
        Map<String, String> pairs = new LinkedHashMap<>();
        boolean replaced = false;
        if (cookieHeader != null && cookieHeader.value() != null) {
            for (String pair : cookieHeader.value().split(";")) {
                String trimmed = pair.trim();
                int eq = trimmed.indexOf('=');
                if (eq <= 0) continue;
                String name = trimmed.substring(0, eq).trim();
                String value = name.equals(cookieName) ? newValue : trimmed.substring(eq + 1).trim();
                if (name.equals(cookieName)) replaced = true;
                pairs.put(name, value);
            }
        }
        if (!replaced) pairs.put(cookieName, newValue);
        StringBuilder rebuilt = new StringBuilder();
        pairs.forEach((name, value) -> {
            if (rebuilt.length() > 0) rebuilt.append("; ");
            rebuilt.append(name).append('=').append(value);
        });
        return marked.withUpdatedHeader("Cookie", rebuilt.toString());
    }

    private static HeaderFinding oracleFinding(SerializedCookieAnalyzer.FindingInfo info, int interactionCount) {
        return new HeaderFinding(
            "Java deserialization confirmed via Collaborator DNS callback (cookie: " + info.cookieName() + ")",
            "Cookie", info.cookieName(),
            "Quimera replayed the original request with cookie '" + info.cookieName() + "' replaced by a " +
            "URLDNS payload (a HashMap<URL,String> whose key resolves its host on deserialization, built " +
            "from plain JDK classes, no gadget library) pointed at a fresh Burp Collaborator subdomain. " +
            "That subdomain received " + interactionCount + " DNS callback(s), meaning the server handed " +
            "our bytes to an unfiltered ObjectInputStream and actually deserialized them. This payload has " +
            "no reachable gadget class, so no command executes and this finding alone proves nothing beyond " +
            "'deserialization happens', use the rCeChAiN exploitation dialog on this cookie to test whether " +
            "a real gadget chain (Commons Collections, etc.) is also on the classpath.",
            "Collaborator interaction(s): " + interactionCount,
            Severity.HIGH, Confidence.FIRM, Category.ACTIVE, "https://cwe.mitre.org/data/definitions/502.html");
    }

    private HttpRequestResponse safeSend(HttpRequest req) {
        try {
            return sender.send(req);
        } catch (Exception ex) {
            SafeLogging.error(api, "[Quimera] Deserialization oracle request error: " + ex.getMessage());
            return null;
        }
    }

    private static Map<String, String> collectHeaders(HttpRequestResponse rr) {
        Map<String, String> headerMap = new LinkedHashMap<>();
        rr.response().headers().forEach(h ->
                com.b3xal.headeranalyzer.util.HeaderMaps.addResponse(headerMap, h.name(), h.value()));
        return headerMap;
    }

    private static String safeToString(Object httpMessage) {
        try { return httpMessage == null ? null : httpMessage.toString(); } catch (Exception ex) { return null; }
    }
}
