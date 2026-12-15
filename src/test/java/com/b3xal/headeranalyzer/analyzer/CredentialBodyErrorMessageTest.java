package com.b3xal.headeranalyzer.analyzer;

import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CredentialBodyErrorMessageTest {
    private static String withProviderContext(String body) {
        return body.contains("{") ? body.replace("{", "{\"provider\":\"googleapis.com\",")
                : "<!-- googleapis.com -->" + body;
    }

    @Test
    void ignoresTokenErrorSentencesAcrossRepresentations() {
        String message = "Error renewing token. Please retry or ask the help desk for assistance.";
        for (String body : List.of(
                "{\"error_refreshing_token\":\"" + message + "\"}",
                "window.messages={errorRefreshingToken: \"" + message + "\"};",
                "<table><tr><td>error_access_token</td><td>" + message + "</td></tr></table>")) {
            assertTrue(CredentialBodyAnalyzer.analyze(withProviderContext(body), "text/html", "response", null).isEmpty(), body);
        }
    }

    @Test
    void retainsOpaqueTokensAndPasswordPassphrases() {
        for (String field : List.of("error_refreshing_token", "error_access_token", "access_token", "password", "error_password", "error_client_secret")) {
            String value = (field.contains("password") || field.contains("secret")) ? "Unable to open seven silver gates!" : "r7Q2m9V4n8L3p6W1x5T0";
            String body = "{\"" + field + "\":\"" + value + "\"}";
            assertTrue(CredentialBodyAnalyzer.analyze(withProviderContext(body), "application/json", "response", null)
                    .stream().anyMatch(f -> f.issueName.contains(field)), field);
        }
    }

    @Test
    void retainsProviderSignatureInsideErrorMessage() {
        String value = "GOCSPX-" + "r7Q2m9V4n8L3p6W1x5T0a9B8c7D6";
        String body = "{\"error_refreshing_token\":\"Unable to renew token " + value + "\"}";
        assertTrue(CredentialBodyAnalyzer.analyze(withProviderContext(body), "application/json", "response", null)
                .stream().anyMatch(f -> f.headerValue.contains(value)));
    }
}
