package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Covers the "HTTP URL with embedded basic-auth credentials" signature
 * (scheme://user:password@host). This URL shape is the most false-positive prone of the
 * credential formats, so the negative cases below are the point of the test: documentation
 * placeholders, port numbers, template interpolation, query-only secrets and bare (dot-less)
 * hosts must never be reported, while a real user:password@dotted.host pair must be.
 *
 * Fixture passwords are synthetic: format-valid, non-placeholder, but obviously not live keys.
 */
class CredentialBasicAuthUrlTest {
    private static final String ISSUE = "HTTP URL with embedded basic-auth credentials";
    /** Non-placeholder, mixed-case/digit value: survives the placeholder filter, is clearly fake. */
    private static final String PW = "A7f3Qz9kLm2pX4";

    private static List<HeaderFinding> scan(String body) {
        return scan(body, "text/javascript", "response");
    }
    private static List<HeaderFinding> scan(String body, String contentType, String location) {
        return CredentialBodyAnalyzer.analyze(body, contentType, location, null);
    }
    private static boolean flagged(List<HeaderFinding> f) {
        return f.stream().anyMatch(x -> x.issueName != null && x.issueName.contains(ISSUE));
    }
    private static HeaderFinding only(List<HeaderFinding> f) {
        return f.stream().filter(x -> x.issueName != null && x.issueName.contains(ISSUE))
                .findFirst().orElseThrow();
    }

    // ---- positives ------------------------------------------------------------------------

    @Test
    void detectsBasicAuthCredentialsInHttpsUrl() {
        assertTrue(flagged(scan("const u='https://svc_account:" + PW + "@api.internal.corp.com/v1';")),
                "https user:password@host");
    }

    @Test
    void detectsBasicAuthCredentialsInPlainHttpUrl() {
        assertTrue(flagged(scan("fetch(\"http://deploy:" + PW + "@build.acme-corp.net/artifact\")")),
                "plain http is just as leaky");
    }

    @Test
    void detectsBasicAuthCredentialsAgainstIpHost() {
        assertTrue(flagged(scan("url = 'https://root:" + PW + "@10.20.30.40/admin'")),
                "dotted IPv4 host counts");
    }

    @Test
    void detectsBasicAuthCredentialsEmbeddedInJsonAndHtml() {
        assertTrue(flagged(CredentialBodyAnalyzer.analyze(
                "{\"endpoint\":\"https://reader:" + PW + "@db.service.io/feed\"}",
                "application/json", "response", null)), "JSON value");
        assertTrue(flagged(CredentialBodyAnalyzer.analyze(
                "<a href=\"https://reader:" + PW + "@db.service.io/feed\">x</a>",
                "text/html", "response", null)), "HTML attribute");
    }

    @Test
    void detectsVcsSchemePrefixedUrl() {
        // git+https / pip dependency URLs with embedded credentials are real leaks.
        assertTrue(flagged(scan("git+https://ci-bot:" + PW + "@code.internal.acme.com/app.git")),
                "git+https:// prefix still matches the inner https URL");
    }

    @Test
    void responseFindingIsLowAndRequestIsInformation() {
        HeaderFinding resp = only(scan("x='https://svc:" + PW + "@host.internal.io/p'"));
        assertEquals(Severity.LOW, resp.severity);
        assertEquals(HeaderFinding.Category.AUTH, resp.category);

        HeaderFinding req = only(scan("https://svc:" + PW + "@host.internal.io/p",
                "application/x-www-form-urlencoded", "request"));
        assertEquals(Severity.INFORMATION, req.severity);
    }

    @Test
    void collapsesRepeatsButKeepsDistinctCredentials() {
        String dup = "https://a:" + PW + "@one.internal.io/x";
        long one = scan(dup + " again " + dup).stream()
                .filter(x -> x.issueName.contains(ISSUE)).count();
        assertEquals(1, one, "identical URL reported once");

        String two = "https://a:" + PW + "@one.internal.io/x https://b:Zk9Wq2Lp7Rt@two.internal.io/y";
        long distinct = scan(two).stream().filter(x -> x.issueName.contains(ISSUE)).count();
        assertEquals(2, distinct, "two distinct credential URLs reported separately");
    }

    // ---- negatives (false-positive prevention) --------------------------------------------

    @Test
    void ignoresDocumentationPlaceholderCredentials() {
        assertFalse(flagged(scan("'https://user:password@example.com/api'")), "user:password@example");
        assertFalse(flagged(scan("'https://username:password@service.example.net/api'")), "username:password");
        assertFalse(flagged(scan("'https://user:pass@internal.host.net/api'")), ":pass@");
        assertFalse(flagged(scan("'https://me:secret@api.corp.net/api'")), ":secret@");
        assertFalse(flagged(scan("'https://me:changeme@api.corp.net/api'")), ":changeme@");
        assertFalse(flagged(scan("'https://me:your-token-here@api.corp.net/api'")), "your-*");
        assertFalse(flagged(scan("'https://realuser:" + PW + "@yourdomain.com/api'")), "yourdomain host");
    }

    @Test
    void ignoresPasswordThatIsItselfAPlaceholderWord() {
        // The literal password equals a non-secret word; treat as an example, not a leak.
        assertFalse(flagged(scan("'https://admin:user@router.lan.net/cfg'")), ":user@");
        assertFalse(flagged(scan("'https://admin:pwd@router.lan.net/cfg'")), ":pwd@");
        assertFalse(flagged(scan("'https://svc:username@router.lan.net/cfg'")), ":username@");
    }

    @Test
    void ignoresUrlWithoutAPassword() {
        // userinfo with no ':password' part is not basic auth.
        assertFalse(flagged(scan("'https://deploy@github.com/org/repo.git'")), "no colon password");
        assertFalse(flagged(scan("'mailto:ops@acme.com'")), "mailto is not http");
    }

    @Test
    void ignoresPortNumberMistakenForPassword() {
        assertFalse(flagged(scan("'https://cdn.site.com:8443/app.js'")), "host:port, no @");
        assertFalse(flagged(scan("'https://api.service.io:8080/v1/data'")), "host:port path");
    }

    @Test
    void ignoresTemplateInterpolationInUserinfo() {
        assertFalse(flagged(scan("const u=`https://${user}:${pass}@${host}.com/api`;")), "JS template");
        assertFalse(flagged(scan("'https://{{user}}:{{pass}}@host.example.org/api'")), "handlebars");
    }

    @Test
    void ignoresBareHostWithoutADot() {
        // A dotted domain or IP is required; a bare label (localhost, a service alias) is skipped
        // to avoid flagging developer snippets. The password here is real-looking on purpose, so
        // only the dot-less host rule can explain the absence of a finding.
        assertFalse(flagged(scan("'https://realuser:" + PW + "@localhost/admin'")), "localhost");
        assertFalse(flagged(scan("'https://realuser:" + PW + "@db/admin'")), "bare alias");
    }

    @Test
    void doesNotDuplicateTheQueryParameterCredentialFinding() {
        // A secret in the query string (no userinfo) is the query scanner's job, not this one.
        List<HeaderFinding> f = scan("'https://api.service.io/v1?access_token=" + PW + "Qp7Zx2Lm9'");
        assertFalse(flagged(f), "no basic-auth finding for a query-string secret");
    }
}
