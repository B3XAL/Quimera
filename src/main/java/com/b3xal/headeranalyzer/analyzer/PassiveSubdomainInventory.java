package com.b3xal.headeranalyzer.analyzer;

import java.net.IDN;
import java.net.URI;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Small, session-only inventory of hosts already present in captured HTTP traffic. It never
 * fetches a URL: entries come from a captured request/response URL, selected URL-bearing headers,
 * or HTTP(S) URLs in an HTML/JavaScript response body.
 */
final class PassiveSubdomainInventory {
    private static final int MAX_HOSTS = 10_000;
    private static final int MAX_SOURCES_PER_HOST = 6;
    // Consume a whole candidate once. A second matcher for // would also see it inside a query.
    private static final String URL_TOKEN_TAIL = "[^\\s\"'\\x60<>\\\\)]++";
    private static final Pattern BODY_URL = Pattern.compile(
            "(?i)(?:(?<![\\w.+:/-])https?:|(?<![^\\s\"'\\x60(]))//" + URL_TOKEN_TAIL);
    private static final Pattern HTML_URL_OR_COMMENT = Pattern.compile(
            "<!--(?s:.*?)(?:-->|\\z)|(?i:\\s(?:href|src|action|formaction|poster|cite)\\s*=\\s*)"
                    + "(//" + URL_TOKEN_TAIL + ")|(?:" + BODY_URL.pattern() + ")");
    // Each Link field entry starts with an angle-bracketed target. Quoted parameters can
    // themselves contain commas, angle brackets and escaped quotes.
    private static final Pattern LINK_ENTRY = Pattern.compile(
            "\\G[ \\t,]*<([^<>\\r\\n]*)>(?:[^,<>\"\\r\\n]++|\"(?:[^\"\\\\\\r\\n]++|\\\\[^\\r\\n])*+\")*+(?:,|\\z)");
    private static final Pattern REFRESH_TARGET = Pattern.compile(
            "(?i)\\A[ \\t]*[0-9]+(?:\\.[0-9]*)?[ \\t]*[;,][ \\t]*url[ \\t]*=[ \\t]*(.+)\\z");
    // Selected multi-label public and shared-hosting suffixes. This is not a full suffix list.
    private static final Set<String> MULTI_LABEL_PUBLIC_SUFFIXES = Set.of(
            "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "org.uk", "plc.uk",
            "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
            "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
            "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
            "com.br", "net.br", "org.br", "com.mx", "com.tr", "com.cn", "net.cn", "org.cn",
            "co.in", "firm.in", "net.in", "org.in", "gen.in", "ind.in",
            "github.io", "appspot.com", "azurewebsites.net", "herokuapp.com", "cloudfront.net",
            "netlify.app", "vercel.app", "pages.dev", "workers.dev", "s3.amazonaws.com");

    private final ConcurrentHashMap<String, Set<String>> sourcesByHost = new ConcurrentHashMap<>();

    void observe(String capturedUrl, Map<String, String> requestHeaders,
                 Map<String, String> responseHeaders, String responseBody) {
        recordUrl(capturedUrl, "captured request/response URL");
        recordUrl(HeaderReportContext.get(requestHeaders, "Referer"), "request header Referer");
        recordReference(HeaderReportContext.get(responseHeaders, "Location"), "response header Location");
        recordReference(HeaderReportContext.get(responseHeaders, "Content-Location"), "response header Content-Location");
        recordLinkTargets(HeaderReportContext.get(responseHeaders, "Link"));
        recordRefreshTarget(HeaderReportContext.get(responseHeaders, "Refresh"));
        recordBodyUrls(responseBody, HeaderReportContext.mime(responseHeaders));
    }

    private void recordLinkTargets(String value) {
        Matcher entries = LINK_ENTRY.matcher(value);
        while (entries.find()) recordReference(entries.group(1), "response header Link");
    }

    private void recordRefreshTarget(String value) {
        Matcher refresh = REFRESH_TARGET.matcher(value);
        if (!refresh.matches()) return;
        String target = refresh.group(1).strip();
        if (target.length() >= 2 && (target.startsWith("\"") && target.endsWith("\"")
                || target.startsWith("'") && target.endsWith("'"))) {
            target = target.substring(1, target.length() - 1);
        }
        recordReference(target, "response header Refresh");
    }

    private void recordReference(String value, String source) {
        String reference = value.strip();
        recordUrl(reference.startsWith("//") ? "https:" + reference : reference, source);
    }

    private void recordBodyUrls(String body, String mime) {
        if (body == null || body.isBlank()) return;
        String normalized = body.replace("\\/", "/");
        boolean html = mime.equals("text/html") || mime.equals("application/xhtml+xml");
        Matcher tokens = (html ? HTML_URL_OR_COMMENT : BODY_URL).matcher(normalized);
        while (tokens.find()) {
            if (!normalized.startsWith("<!--", tokens.start())) {
                String unquotedAttribute = html ? tokens.group(1) : null;
                recordReference(unquotedAttribute == null ? tokens.group() : unquotedAttribute, "URL in response body");
            }
        }
    }

    List<String> sourcesFor(String host) {
        Set<String> sources = sourcesByHost.get(normalizeHost(host));
        if (sources == null) return List.of();
        return sources.stream().sorted(Comparator.naturalOrder()).toList();
    }

    boolean contains(String host) {
        return sourcesByHost.containsKey(normalizeHost(host));
    }

    Set<String> hosts() {
        return Set.copyOf(sourcesByHost.keySet());
    }

    static boolean isHttpDomain(String host) {
        String normalized = normalizeHost(host);
        return normalized.contains(".") && !normalized.matches("[0-9.]+") && !normalized.contains(":");
    }

    public static String registrableDomain(String host) {
        return registrableDomain(host, MULTI_LABEL_PUBLIC_SUFFIXES);
    }

    static String registrableDomain(String host, Set<String> multiLabelSuffixes) {
        String normalized = normalizeHost(host);
        if (!isHttpDomain(normalized)) return "";
        String[] labels = normalized.split("\\.");
        if (labels.length < 2) return "";
        String suffix = labels[labels.length - 1];
        int suffixStart = labels.length - 1;
        for (int i = labels.length - 2; i >= 0; i--) {
            suffix = labels[i] + "." + suffix;
            if (multiLabelSuffixes.contains(suffix)) suffixStart = i;
        }
        if (suffixStart == 0) return "";
        return String.join(".", java.util.Arrays.copyOfRange(labels, suffixStart - 1, labels.length));
    }

    static boolean isStrictSubdomain(String candidate, String baseDomain) {
        String host = normalizeHost(candidate);
        String base = normalizeHost(baseDomain);
        return !host.equals(base) && host.endsWith("." + base);
    }

    static boolean sameDnsHost(String first, String second) {
        return normalizeHost(first).equals(normalizeHost(second));
    }

    private void recordUrl(String rawUrl, String source) {
        if (rawUrl == null || rawUrl.isBlank()) return;
        try {
            URI uri = URI.create(rawUrl.strip());
            if (uri.getScheme() == null || !uri.getScheme().equalsIgnoreCase("http") && !uri.getScheme().equalsIgnoreCase("https")) return;
            if (uri.getRawUserInfo() != null || uri.getPort() > 65535) return;
            String host = normalizeHost(uri.getHost());
            if (!isHttpDomain(host)) return;
            if (!sourcesByHost.containsKey(host) && sourcesByHost.size() >= MAX_HOSTS) return;
            Set<String> sources = sourcesByHost.computeIfAbsent(host, ignored -> ConcurrentHashMap.newKeySet());
            if (sources.size() < MAX_SOURCES_PER_HOST) sources.add(source);
        } catch (IllegalArgumentException ignored) {
            // A malformed URL in a page must not affect passive analysis of the response.
        }
    }

    /** Record a bare host (not a URL) under a named source, e.g. a host enumerated from Burp's own
     * Site map. Same normalization and bounds as {@link #recordUrl}. */
    void recordHost(String host, String source) {
        String normalized = normalizeHost(host);
        if (!isHttpDomain(normalized)) return;
        if (!sourcesByHost.containsKey(normalized) && sourcesByHost.size() >= MAX_HOSTS) return;
        Set<String> sources = sourcesByHost.computeIfAbsent(normalized, ignored -> ConcurrentHashMap.newKeySet());
        if (sources.size() < MAX_SOURCES_PER_HOST) sources.add(source);
    }

    private static String normalizeHost(String host) {
        if (host == null) return "";
        String normalized = host.strip().replaceFirst("\\.$", "").toLowerCase(Locale.ROOT);
        try {
            return IDN.toASCII(normalized, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException ignored) {
            return "";
        }
    }
}
