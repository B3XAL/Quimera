package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.config.CookiesAndAuthConfig;
import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Quimera's own "Authentication token passed in URL query string" check is name-driven and only
 * TENTATIVE, so it must not fire when the value is plainly not a token (a boolean flag, a short
 * word, a small id). Also pins that a parameter whose name merely contains "session"
 * (avoidLoadInSession) never triggers any Quimera query-string finding. That specific report is
 * Burp's built-in "Session token in URL" passive check, which an extension cannot suppress.
 */
class AuthQueryTokenFalsePositiveTest {
    private static final String TOKEN_ISSUE = "Authentication token passed in URL query string";
    private final CookiesAndAuthConfig config = new QuimeraSettings().cookiesAndAuthConfig();

    private List<HeaderFinding> q(String url) {
        return AuthHeaderAnalyzer.analyze(url, Map.of(), config);
    }
    private boolean tokenInUrl(List<HeaderFinding> f) {
        return f.stream().anyMatch(x -> x.issueName != null && x.issueName.contains(TOKEN_ISSUE));
    }
    private boolean anyQueryFinding(List<HeaderFinding> f) {
        return f.stream().anyMatch(x -> x.issueName != null && x.issueName.contains("URL query string"));
    }

    // ---- false positives that must be silenced ---------------------------------------------

    @Test
    void doesNotFlagBooleanOrFlagValuesUnderTokenLikeNames() {
        assertFalse(tokenInUrl(q("https://app.test/p?token=True")), "token=True");
        assertFalse(tokenInUrl(q("https://app.test/p?access_token=false")), "access_token=false");
        assertFalse(tokenInUrl(q("https://app.test/p?session_id=on")), "session_id=on");
        assertFalse(tokenInUrl(q("https://app.test/p?jwt=null")), "jwt=null");
    }

    @Test
    void doesNotFlagShortSingleCharsetValuesUnderTokenLikeNames() {
        assertFalse(tokenInUrl(q("https://app.test/p?sid=1")), "sid=1");
        assertFalse(tokenInUrl(q("https://app.test/p?token=42")), "numeric id");
        assertFalse(tokenInUrl(q("https://app.test/p?token=active")), "short word");
    }

    @Test
    void reportedUrlProducesNoQuimeraQueryFinding() {
        // The exact URL from the false-positive report. None of its parameter names
        // (idd, version, avoidLoadInSession) are token-like to Quimera, so Quimera is silent;
        // the "Session token in URL" issue the user saw comes from Burp's own scanner.
        List<HeaderFinding> f = q("https://www.lamylinenew.fr/Content/Document.aspx"
                + "?idd=JU0005922888&version=Vigente&avoidLoadInSession=True");
        assertFalse(anyQueryFinding(f), "Quimera raises no URL query-string auth finding here");
    }

    @Test
    void doesNotFlagNullValuedPasswordOrTokenParameters() {
        // An unfilled registration form serialized every field as the string "null".
        String url = "https://www.lamylinenew.fr/Link/LinkToPublicationCheckLogin"
                + "?Name=null&Surname=null&Email=null&Token=null&IntranetId=null&AdminId=-1"
                + "&Password=null&Password2=null&TypeRegister=null&AcceptCondicitons=false";
        assertFalse(anyQueryFinding(q(url)), "null/sentinel values are not credentials");
        assertFalse(anyQueryFinding(q("https://app.test/p?Password=null")), "Password=null alone");
    }

    // ---- real tokens must still be reported (no over-suppression) --------------------------

    @Test
    void stillFlagsGenuineTokenValues() {
        assertTrue(tokenInUrl(q("https://app.test/p?token=A1b2C3d4E5f6G7h8")),
                "mixed letters+digits, 16 chars");
        assertTrue(tokenInUrl(q("https://app.test/p?access_token=a1b2c3d4e5f6a7b8c9d0e1f2")),
                "long hex value");
    }

    @Test
    void stillFlagsClientSecretRegardlessOfValueShape() {
        HeaderFinding f = q("https://app.test/oauth?client_secret=Zq7KpR2mLt9x").stream()
                .filter(x -> x.issueName != null && x.issueName.contains("client_secret"))
                .findFirst().orElseThrow();
        assertEquals(Severity.HIGH, f.severity);
    }
}
