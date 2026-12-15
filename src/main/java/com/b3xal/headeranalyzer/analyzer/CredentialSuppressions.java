package com.b3xal.headeranalyzer.analyzer;

import burp.api.montoya.persistence.PersistedObject;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.UrlAnalysisResult;
import com.b3xal.headeranalyzer.util.JsonUtil;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Project-local exceptions, scoped to one host, finding type, and exact credential value. */
public final class CredentialSuppressions {
    private static final String PERSISTENCE_KEY = "credentialFalsePositives.v1";
    private static final int MAX_RULES = 2_000;

    public record Rule(String host, String issue, String location, String fingerprint) {
        @Override public String toString() {
            return host + " | " + issue + " | " + location + " | " + fingerprint.substring(0, 12);
        }
    }

    private final PersistedObject project;
    private volatile Set<Rule> rules;

    public CredentialSuppressions(PersistedObject project) {
        this.project = project;
        this.rules = project == null ? Set.of() : decode(project.getString(PERSISTENCE_KEY));
    }

    public List<Rule> rules() {
        return rules.stream().sorted(java.util.Comparator.comparing(Rule::toString)).toList();
    }

    public static String valueFor(HeaderFinding finding) {
        return CredentialBodyAnalyzer.suppressionValue(finding);
    }

    public synchronized void suppress(String url, HeaderFinding finding) {
        String host = host(url);
        String value = valueFor(finding);
        if (host == null || value == null) throw new IllegalArgumentException("Select a single response credential finding.");
        Rule rule = rule(host, finding, value);
        if (rules.contains(rule)) return;
        if (rules.size() >= MAX_RULES) throw new IllegalStateException("Remove an existing false-positive rule first.");
        Set<Rule> updated = new LinkedHashSet<>(rules);
        updated.add(rule);
        save(updated);
    }

    public synchronized void restore(List<Rule> selected) {
        Set<Rule> updated = new LinkedHashSet<>(rules);
        if (updated.removeAll(selected)) save(updated);
    }

    public List<HeaderFinding> filter(String url, List<HeaderFinding> findings) {
        Set<Rule> snapshot = rules;
        if (snapshot.isEmpty() || findings.isEmpty()) return findings;
        String host = host(url);
        if (host == null || snapshot.stream().noneMatch(r -> r.host.equals(host))) return findings;
        List<HeaderFinding> retained = new ArrayList<>(findings.size());
        for (HeaderFinding finding : findings) {
            String value = valueFor(finding);
            if (value == null || !snapshot.contains(rule(host, finding, value))) retained.add(finding);
        }
        return retained.size() == findings.size() ? findings : List.copyOf(retained);
    }

    public UrlAnalysisResult filter(UrlAnalysisResult result) {
        var retained = filter(result.url, result.findings);
        return retained == result.findings ? result : result.withReplacedFindings(retained);
    }

    private void save(Set<Rule> updated) {
        if (project != null) project.setString(PERSISTENCE_KEY, JsonUtil.write(updated.stream().map(r -> Map.of(
                "host", r.host, "issue", r.issue, "location", r.location, "fingerprint", r.fingerprint)).toList()));
        rules = Set.copyOf(updated);
    }

    private static Set<Rule> decode(String data) {
        if (data == null) return Set.of();
        try {
            Set<Rule> decoded = new LinkedHashSet<>();
            for (Map<String, Object> row : JsonUtil.objectList(JsonUtil.parse(data, 4))) {
                String host = JsonUtil.str(row, "host", "");
                String issue = JsonUtil.str(row, "issue", "");
                String location = JsonUtil.str(row, "location", "");
                String fingerprint = JsonUtil.str(row, "fingerprint", "");
                if (!host.isBlank() && host.length() <= 255 && !issue.isBlank() && issue.length() <= 512
                        && "(response body)".equals(location) && fingerprint.matches("[0-9a-f]{64}")) {
                    decoded.add(new Rule(host, issue, location, fingerprint));
                    if (decoded.size() >= MAX_RULES) break;
                }
            }
            return Set.copyOf(decoded);
        } catch (RuntimeException ignored) {
            return Set.of();
        }
    }

    private static String host(String url) {
        if (url == null) return null;
        try {
            URI uri = URI.create(url);
            String host = uri.getHost();
            if (host == null || !("http".equalsIgnoreCase(uri.getScheme())
                    || "https".equalsIgnoreCase(uri.getScheme()))) return null;
            return host.toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private static Rule rule(String host, HeaderFinding finding, String value) {
        try {
            byte[] fingerprint = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return new Rule(host, finding.issueName, finding.headerName, HexFormat.of().formatHex(fingerprint));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
