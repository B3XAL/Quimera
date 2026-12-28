package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CredentialJsFalsePositiveTest {
    private static final String SECRET = "mD8hQ2A9JxV7sY4pKcR6Wz3q";

    @Test
    void runtimeQueryTokenDoesNotHideLiteralTokenOrCredentialInUrl() {
        String literal = "token='" + SECRET + "'";
        String body = """
                let url = loginConfig.endpoint;
                url += '?token=' + loginData.token + '&tenant=' + loginData.tenant;
                const settings = { provider: 'api.mapbox.com' };
                """ + "const " + literal + ";\n"
                + "const endpoint = 'https://example.test/sign-in?access_token=" + SECRET + "';";

        var findings = scan(body);
        assertEquals(2, findings.size());
        assertEquals(Set.of(
                "Authentication secret embedded in client-visible response: token",
                "Credential in URL query parameter: access_token"), issueNames(findings));
        assertEquals(Set.of(literal, SECRET), evidence(findings));
    }

    @Test
    void keepsQuotedTokenValuesWithoutTheSurroundingQueryFragments() {
        String assignment = "token=' + loginData.token + '";
        assertEquals(Set.of(assignment), evidence(scan("const " + assignment + ";")));
    }

    @Test
    void qualifiedTemplateNamespacePrefixDoesNotHideOpaqueKeys() {
        String literal = "options.TemplateKey = '" + SECRET + "'";
        String opaquePrefix = "view.TemplateKey = '" + SECRET + ".'";
        String body = """
                const provider = 'api.mapbox.com';
                view.TemplateKey = 'catalog.views.detail.dialog.' + Module.current().name.toLowerCase();
                """ + literal + ";\n" + opaquePrefix + " + Module.current().name;";

        assertEquals(Set.of(literal, opaquePrefix), evidence(scan(body)));
    }

    @Test
    void frenchPasswordPromptsDoNotHideCredentialsInTheSameBundle() {
        String providerSecret = "GOCSPX-abcdefghijklmnopqrstuvwxyz12";
        String password = "'password': 'Seven silver gates under moonlight!'";
        String confirmation = "'confirm_password': '" + SECRET + "'";
        String configPassword = "'DATABASE_PASSWORD': 'Veuillez saisir un mot de passe'";
        String body = """
                const labels = {
                    'password'          : 'veuillez saisir un mot de passe',
                    'confirm_password'  : 'veuillez confirmer le mot de passe',
                };
                """ + "const credentials = {" + password + ", " + confirmation + ", " + configPassword + "};\n"
                + "const providerValue = '" + providerSecret + "';";

        assertEquals(Set.of(password, confirmation, configPassword, providerSecret), evidence(scan(body)));
        assertEquals(Set.of(password, confirmation, configPassword, providerSecret), evidence(
                CredentialBodyAnalyzer.analyze("<script>" + body + "</script>", "text/html", "response", null)));
    }

    @Test
    void frenchPasswordPromptsSuppressedInAnyContextButValuesWithExtraTokensStillFlagged() {
        // Per user request, a known French password-prompt phrase is treated as a UI label like
        // the Spanish/English ones: suppressed regardless of field (password/confirm_password),
        // quote style or surrounding context. Only a value carrying an extra opaque token (7M3zB)
        // is still reported, because it no longer matches the prompt phrase in full.
        String oppositePrompt = "'password': 'Veuillez confirmer le mot de passe'";
        String longerValue = "'confirm_password': 'Veuillez confirmer le mot de passe 7M3zB'";
        String assignment = "password = 'Veuillez saisir un mot de passe'";
        assertEquals(Set.of(longerValue), evidence(scan(
                "const credentials = {" + oppositePrompt + ", " + longerValue + "}; const " + assignment + ";")));

        String json = "{\"password\":\"Veuillez saisir un mot de passe\"}";
        assertTrue(CredentialBodyAnalyzer.analyze(json, "application/json", "response", null).stream()
                .noneMatch(f -> f.issueName.endsWith(": password")));
    }

    @Test
    void frenchPromptsSuppressedInHtmlDiagnosticsButRealSecretsStillFound() {
        String debugPassword = "'password': 'Veuillez saisir un mot de passe'";
        String debugConfirmation = "'confirm_password': 'Veuillez confirmer le mot de passe'";
        String realSecret = "'DATABASE_PASSWORD': 'Zx9Kq2Lp7RtVn4Ms1Wd'";
        String html = "<pre>{" + debugPassword + ", " + debugConfirmation + ", " + realSecret + "}</pre>";
        // The French prompts are labels even in a plain HTML page outside any <script> (the exact
        // shape of the reported false positive); the opaque DATABASE_PASSWORD value is still found.
        assertEquals(Set.of(realSecret),
                evidence(CredentialBodyAnalyzer.analyze(html, "text/html", "response", null)));

        assertTrue(evidence(CredentialBodyAnalyzer.analyze(
                "<!-- <script>{" + debugPassword + "}</script> -->", "text/html", "response", null)).isEmpty());
        assertTrue(evidence(CredentialBodyAnalyzer.analyze(
                "<script type='text/plain'>{" + debugConfirmation + "}</script>", "text/html", "response", null)).isEmpty());
    }

    @Test
    void repeatedQueryExpressionsLeaveRoomForLaterSecretsInThePassivePipeline() {
        StringBuilder body = new StringBuilder();
        for (int i = 0; i < 20; i++) {
            body.append("url += \"?tenant=1&token=\" + sessionData").append(i)
                    .append(".current.token + \"&locale=\" + locale;\n");
        }
        String literal = "token = '" + SECRET + "'";
        String providerSecret = "GOCSPX-abcdefghijklmnopqrstuvwxyz12";
        body.append("const ").append(literal).append(";\nconst serviceValue = '")
                .append(providerSecret).append("';");

        var engine = new HeaderAnalysisEngine(new RuleStore(null), new QuimeraSettings());
        var findings = engine.analyzeCredentialBodies("https://example.test/assets/config.js",
                Map.of("content-type", "application/javascript; charset=utf-8"), Map.of(), body.toString(), "");
        assertEquals(Set.of(literal, providerSecret), evidence(findings));
    }

    private static List<HeaderFinding> scan(String body) {
        return CredentialBodyAnalyzer.analyze(body, "text/javascript", "response", null);
    }

    private static Set<String> issueNames(List<HeaderFinding> findings) {
        return findings.stream().map(f -> f.issueName).collect(Collectors.toSet());
    }

    private static Set<String> evidence(List<HeaderFinding> findings) {
        return findings.stream().map(f -> f.headerValue).collect(Collectors.toSet());
    }
}
