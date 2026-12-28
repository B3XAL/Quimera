package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.HeaderFinding.Category;
import com.b3xal.headeranalyzer.model.RetestRecord;
import com.b3xal.headeranalyzer.model.UrlAnalysisResult;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Describes which parts of a captured exchange can demonstrate that a finding is gone. */
final class RetestEvidence {
    private static final Pattern LOGIN_LOCATION = Pattern.compile(
            "(?i)(?:^|[/._-])(?:login|log-in|logon|sign-in|signin|sso|authorize|oauth2?)(?:[/._?&#-]|$)");
    private static final Pattern HEADER_NAME = Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]+");
    private static final Set<RuleCheck> DISCLOSURES = HeaderRules.all().stream()
            .flatMap(rule -> rule.checks.stream()
                    .filter(check -> check.category == Category.INFORMATION_DISCLOSURE)
                    .map(check -> new RuleCheck(rule.headerName.toLowerCase(Locale.ROOT), check.issueName)))
            .collect(Collectors.toUnmodifiableSet());
    private static final Set<RuleCheck> HEADER_RULES = HeaderRules.all().stream()
            .flatMap(rule -> java.util.stream.Stream.concat(
                    rule.checks.stream().map(check -> check.issueName),
                    rule.missingIssueName == null ? java.util.stream.Stream.empty()
                            : java.util.stream.Stream.of(rule.missingIssueName))
                    .map(issue -> new RuleCheck(rule.headerName.toLowerCase(Locale.ROOT), issue)))
            .collect(Collectors.toUnmodifiableSet());
    private static final Set<String> REDIRECT_POLICY_HEADERS = Set.of(
            "strict-transport-security", "referrer-policy", "access-control-allow-origin",
            "access-control-allow-credentials", "timing-allow-origin");
    private static final List<String> COMPARISON_HEADERS = List.of("Content-Type", "Content-Disposition",
            "Content-Encoding", "Location", "WWW-Authenticate");

    private record RuleCheck(String header, String issue) {}
    record CookieScope(String name, String domain, String path, boolean hostOnly, boolean partitioned) {}

    private final UrlAnalysisResult before;
    private final UrlAnalysisResult fresh;
    private final String requestIssue;
    private final RetestRecord.ResponseContext beforeContext;
    private final String responseIssue;

    RetestEvidence(UrlAnalysisResult before, UrlAnalysisResult fresh, String requestIssue) {
        this.before = before;
        this.fresh = fresh;
        this.requestIssue = requestIssue;
        this.beforeContext = responseContext(before);
        this.responseIssue = requestIssue != null || "browser".equals(before.probeLabel)
                ? requestIssue : compareResponse(before.statusCode, beforeContext, before, fresh);
    }

    String responseIssue() {
        return responseIssue;
    }

    String absenceIssue(HeaderFinding finding, RetestRecord.OriginalEvidence original) {
        if (requestIssue != null) return requestIssue;
        boolean historical = original != null && !original.capturedAt().equals(before.timestamp);
        RetestRecord.ResponseContext originalContext = historical ? original.responseContext() : beforeContext;
        if (historical && originalContext == null) return "The original response context is unavailable";
        String contextIssue = historical && !"browser".equals(before.probeLabel)
                ? compareResponse(original.statusCode(), originalContext, before, fresh) : responseIssue;
        if (contextIssue != null) return contextIssue;
        String name = finding.headerName.toLowerCase(Locale.ROOT);
        if ("browser".equals(before.probeLabel) || finding.category == Category.DOM
                || name.startsWith("(browser:")) return "A comparable browser observation is required";
        if (before.probeLabel != null || finding.category == Category.ACTIVE) {
            return "The probe did not provide comparable negative evidence";
        }
        if (CookieConsistencyAnalyzer.requiresMultipleResponses(finding)) {
            return "The cookie comparison requires evidence from multiple responses";
        }
        if (finding.category == Category.COOKIE && !name.startsWith("(") && !name.equals("set-cookie")) {
            return "The finding requires evidence from the original session workflow";
        }

        if (name.equals("set-cookie") && (finding.category == Category.COOKIE || finding.category == Category.AUTH)) {
            Set<CookieScope> scopes = originalCookieScopes(finding);
            Set<CookieScope> issued = header(fresh, "Set-Cookie").lines()
                    .filter(value -> !CookieAnalyzer.isBeingDeleted(value, CookieAnalyzer.parseAttrs(value)))
                    .map(value -> cookieScope(fresh, value)).filter(Objects::nonNull).collect(Collectors.toSet());
            if (scopes.isEmpty() || !issued.containsAll(scopes)) {
                return "The original cookie was not issued";
            }
            if (!finding.issueName.startsWith("Cookie value duplicated into browser Web Storage:")) return null;
            return compareBody(finding, originalContext);
        }

        if (finding.category == Category.AUTH && requestLocation(name)) {
            return "The original request credential requires updated request evidence";
        }

        // A rule that inspects a header can be rechecked even when the response has no page body.
        // Document checks and body disclosures still need the representation that the rule inspects.
        if (directResponseHeader(finding, name)) return null;
        if (name.equals("strict-transport-security")) {
            return HeaderReportContext.staticAsset(fresh.rawHeaders, fresh.url)
                    && finding.category == Category.SECURITY_MISSING
                    ? "The response is no longer an applicable document or endpoint" : null;
        }
        if (isRedirect(fresh.statusCode) && REDIRECT_POLICY_HEADERS.contains(name)) {
            return null;
        }
        if (HEADER_RULES.contains(new RuleCheck(name, finding.issueName))
                && !HeaderReportContext.owns(name) && !HeaderReportContext.isFramingFinding(finding)
                && finding.category != Category.CSP) {
            var candidate = new ArrayList<>(List.of(finding));
            HeaderAnalysisEngine.applyContextFilter(candidate, fresh.statusCode, mime(fresh), fresh.url, fresh.method);
            return candidate.isEmpty() ? "The response does not meet the conditions for the original check" : null;
        }
        if (isRedirect(fresh.statusCode) && documentCheck(finding, name)) {
            return "The redirect does not provide comparable evidence for this finding";
        }
        return compareBody(finding, originalContext);
    }

    private boolean requestLocation(String name) {
        if (name.equals("(request body)") || name.equals("(url query string)")) return true;
        if (name.startsWith("(") || before.originalRequest == null) return false;
        return before.originalRequest.headers().stream().anyMatch(field -> field.name().equalsIgnoreCase(name));
    }

    private boolean directResponseHeader(HeaderFinding finding, String name) {
        if (!HEADER_NAME.matcher(name).matches()) return false;
        if (finding.isUserDefined()) return true;
        if (finding.category != Category.INFORMATION_DISCLOSURE) return false;
        String headerValue = header(before, name).strip();
        return DISCLOSURES.contains(new RuleCheck(name, finding.issueName))
                || !headerValue.isEmpty() && headerValue.equals(Objects.toString(finding.headerValue, "").strip());
    }

    private static boolean documentCheck(HeaderFinding finding, String name) {
        return HEADER_NAME.matcher(name).matches() && finding.category != Category.AUTH
                && finding.category != Category.STORAGE;
    }

    private static String compareResponse(int originalStatus, RetestRecord.ResponseContext original,
                                          UrlAnalysisResult before, UrlAnalysisResult fresh) {
        int status = fresh.statusCode;
        URI target = isRedirect(status) ? redirectTarget(fresh, header(fresh, "Location")) : null;
        if (status == 401 || status == 403 || status == 407
                || target != null && LOGIN_LOCATION.matcher(target.getPath()).find()
                || !header(fresh, "WWW-Authenticate").isBlank() && originalHeader(original, "WWW-Authenticate").isBlank()
                || !sameRequestHeader(before, fresh, "Authorization") || !sameRequestHeader(before, fresh, "Cookie")) {
            return "Authentication required, changed or access denied";
        }
        if (status < 200 || status >= 600 || status != originalStatus || status == 304 || status == 206
                || !header(fresh, "Content-Range").isBlank()) {
            return status > 0 ? "Non-comparable response (HTTP " + status + ")" : "No usable response";
        }
        if (!sameRequestHeader(before, fresh, "Host") || !sameRequestHeader(before, fresh, "Origin")
                || !sameRequestHeader(before, fresh, "Sec-Fetch-Dest")) return "The request context changed";
        if (isRedirect(status)) {
            URI originalLocation = redirectTarget(before, originalHeader(original, "Location"));
            if (originalLocation == null || target == null) return "The redirect destination is unavailable";
            if (!originalLocation.equals(target)) return "The redirect destination changed";
        }
        if (mime(fresh).equals("text/html") && hasPasswordInput(fresh) && !original.passwordInput()) {
            return "Possible authentication page";
        }
        return null;
    }

    private String compareBody(HeaderFinding finding, RetestRecord.ResponseContext original) {
        if (!mime(originalHeader(original, "Content-Type")).equals(mime(fresh))) return "The response content type changed";
        if (!originalHeader(original, "Content-Disposition").equalsIgnoreCase(header(fresh, "Content-Disposition"))
                || !originalHeader(original, "Content-Encoding").equalsIgnoreCase(header(fresh, "Content-Encoding"))) {
            return "The response representation changed";
        }
        if (fresh.statusCode == 204 || fresh.statusCode == 205 || fresh.contentLength <= 0
                || "HEAD".equalsIgnoreCase(fresh.method)) return "The response body is unavailable";
        if (isRedirect(fresh.statusCode) && mime(fresh).isBlank()
                && fresh.originalResponse == null && (fresh.rawResponse == null || fresh.rawResponse.isBlank())) {
            return "The redirect does not provide comparable evidence for this finding";
        }
        if (finding.headerName.equalsIgnoreCase("(response body)")) {
            String body = fresh.originalResponse == null ? null : fresh.originalResponse.bodyToString();
            int scanLimit = ClientCryptoKeyAnalyzer.isFinding(finding) ? ClientCryptoKeyAnalyzer.MAX_BODY
                    : finding.category == Category.AUTH ? CredentialBodyAnalyzer.MAX_BODY : Integer.MAX_VALUE;
            if (scanLimit != Integer.MAX_VALUE && (body == null ? fresh.contentLength : body.length()) > scanLimit) {
                return "The response exceeds the original check's body inspection limit";
            }
        }
        return null;
    }

    private Set<CookieScope> originalCookieScopes(HeaderFinding finding) {
        if (finding.category == Category.COOKIE) {
            CookieScope scope = cookieScope(before, finding.headerValue);
            return scope == null ? Set.of() : Set.of(scope);
        }
        String value = Objects.toString(finding.headerValue, "");
        if (value.isBlank()) return Set.of();
        boolean jwt = JwtAnalyzer.looksLikeJwt(value);
        return header(before, "Set-Cookie").lines()
                .filter(line -> !CookieAnalyzer.isBeingDeleted(line, CookieAnalyzer.parseAttrs(line)))
                .filter(line -> {
                    String cookieValue = CookieAnalyzer.parseValue(line);
                    return line.equals(value) || cookieValue.equals(value)
                            || jwt && StructuredCookieJwtAnalyzer.extract(cookieValue).stream()
                                    .anyMatch(candidate -> candidate.token().equals(value));
                })
                .map(line -> cookieScope(before, line)).filter(Objects::nonNull).collect(Collectors.toSet());
    }

    static CookieScope cookieScope(UrlAnalysisResult result, String value) {
        if (value == null || value.indexOf('=') < 1) return null;
        String domain = result.host.toLowerCase(Locale.ROOT);
        String requestPath = result.path.split("\\?", 2)[0];
        String path = CookieConsistencyAnalyzer.defaultPath(requestPath);
        boolean hostOnly = true;
        boolean pathSpecified = false;
        boolean partitioned = false;
        String[] parts = value.split(";");
        for (int i = 1; i < parts.length; i++) {
            String attribute = parts[i].strip();
            int equals = attribute.indexOf('=');
            String name = (equals < 0 ? attribute : attribute.substring(0, equals)).strip();
            String argument = equals < 0 ? "" : attribute.substring(equals + 1).strip();
            if ("Domain".equalsIgnoreCase(name) && !argument.isEmpty()) {
                if (!hostOnly) return null;
                hostOnly = false;
                domain = argument.replaceFirst("^\\.", "").toLowerCase(Locale.ROOT);
            } else if ("Path".equalsIgnoreCase(name) && argument.startsWith("/")) {
                if (pathSpecified) return null;
                pathSpecified = true;
                path = argument;
            } else if ("Partitioned".equalsIgnoreCase(name)) {
                partitioned = true;
            }
        }
        return new CookieScope(CookieAnalyzer.parseName(value), domain, path, hostOnly, partitioned);
    }

    private static boolean sameRequestHeader(UrlAnalysisResult before, UrlAnalysisResult fresh, String name) {
        if (before.originalRequest == null || fresh.originalRequest == null) return true;
        List<String> previous = before.originalRequest.headers().stream()
                .filter(field -> field.name().equalsIgnoreCase(name)).map(field -> field.value().strip()).toList();
        List<String> current = fresh.originalRequest.headers().stream()
                .filter(field -> field.name().equalsIgnoreCase(name)).map(field -> field.value().strip()).toList();
        return previous.equals(current);
    }

    private static boolean isRedirect(int status) {
        return switch (status) {
            case 301, 302, 303, 307, 308 -> true;
            default -> false;
        };
    }

    private static URI redirectTarget(UrlAnalysisResult result, String location) {
        if (location.isBlank() || location.indexOf('\r') >= 0 || location.indexOf('\n') >= 0) return null;
        try {
            URI request = URI.create(result.originalRequest == null ? result.url : result.originalRequest.url());
            if (request.getHost() == null) return null;
            if (result.originalRequest == null && result.path.startsWith("/")) {
                request = URI.create(request.getScheme() + "://" + request.getRawAuthority() + result.path);
            }
            URI reference = URI.create(location.strip());
            // A query-only Location inherits the current path. URI.resolve uses the parent path.
            URI target = (location.strip().startsWith("?")
                    ? URI.create(request.getScheme() + "://" + request.getRawAuthority()
                            + request.getRawPath() + reference)
                    : request.resolve(reference)).normalize();
            return target.getHost() != null && target.getRawUserInfo() == null
                    && ("http".equalsIgnoreCase(target.getScheme()) || "https".equalsIgnoreCase(target.getScheme()))
                    ? target : null;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    static String mime(UrlAnalysisResult result) {
        return mime(header(result, "Content-Type"));
    }

    private static String mime(String contentType) {
        return contentType.split(";", 2)[0].strip().toLowerCase(Locale.ROOT);
    }

    static RetestRecord.ResponseContext responseContext(UrlAnalysisResult result) {
        Map<String, String> headers = new LinkedHashMap<>();
        for (String name : COMPARISON_HEADERS) headers.put(name, header(result, name));
        return new RetestRecord.ResponseContext(headers, mime(result).equals("text/html") && hasPasswordInput(result));
    }

    private static String header(UrlAnalysisResult result, String name) {
        return HeaderReportContext.get(result.rawHeaders, name);
    }

    private static String originalHeader(RetestRecord.ResponseContext original, String name) {
        return original.headers().getOrDefault(name, "");
    }

    private static boolean hasPasswordInput(UrlAnalysisResult result) {
        String body = result.originalResponse == null
                ? Objects.toString(result.rawResponse, "") : result.originalResponse.bodyToString();
        return body != null && HeaderReportContext.hasActivePasswordInput(body.substring(0, Math.min(body.length(), 256_000)));
    }
}
