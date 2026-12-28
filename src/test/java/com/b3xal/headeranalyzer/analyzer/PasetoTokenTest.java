package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.config.QuimeraSettings;
import com.b3xal.headeranalyzer.model.Severity;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class PasetoTokenTest {
    private static final String CLAIMS = "{\"exp\":\"2030-01-01T00:00:00Z\",\"plan\":\"example\"}";

    @Test
    void readsOnlyPublicClaimNamesAcrossTheFourEnvelopeVersions() {
        Map.of("v1", 256, "v2", 64, "v3", 96, "v4", 64).forEach((version, signatureBytes) -> {
            String bearer = publicToken(version, CLAIMS, signatureBytes);
            var findings = AuthHeaderAnalyzer.analyze("https://example.test/api",
                    Map.of("Authorization", "Bearer " + bearer), new QuimeraSettings().cookiesAndAuthConfig());
            assertEquals(1, findings.size());
            var finding = findings.getFirst();
            assertEquals("PASETO authorization token observed", finding.issueName);
            assertEquals(Severity.INFORMATION, finding.severity);
            assertTrue(finding.evidence.contains("Readable claims: exp, plan"));
            assertFalse(finding.evidence.contains("2030-01-01"));
            assertTrue(finding.description.contains("has not been verified"));
        });
    }

    @Test
    void recognizesEncryptedEnvelopeWithFooterAndFlagsPlaintextTransport() {
        String bearer = "v4.local." + b64(new byte[75]) + "." + b64("key-id".getBytes(StandardCharsets.UTF_8));
        var finding = AuthHeaderAnalyzer.analyze("http://example.test/api", Map.of("Authorization", "Bearer " + bearer),
                new QuimeraSettings().cookiesAndAuthConfig()).getFirst();
        assertEquals(Severity.HIGH, finding.severity);
        assertTrue(finding.description.contains("encrypted"));
        assertFalse(finding.evidence.contains("Readable claims"));
    }

    @Test
    void rejectsPrefixOnlyInvalidPayloadsAndNonCanonicalSegments() {
        for (String value : List.of("v4.public.example", "v4.local." + b64(new byte[64]),
                "v9.public." + b64(new byte[100]), "v4.local." + b64(new byte[76]) + ".Zh",
                publicToken("v4", "not-json", 64), publicToken("v4", "[]", 64),
                publicToken("v4", CLAIMS, 63), publicToken("v4", CLAIMS, 64) + ".",
                publicToken("v4", "{\"x\":" + "[".repeat(80) + "0" + "]".repeat(80) + "}", 64))) {
            assertNull(PasetoToken.parse(value));
        }
    }

    private static String publicToken(String version, String claims, int signatureBytes) {
        byte[] bytes = claims.getBytes(StandardCharsets.UTF_8);
        // Synthetic envelope with a dummy signature to exercise structural inspection only.
        return version + ".public." + b64(Arrays.copyOf(bytes, bytes.length + signatureBytes));
    }

    private static String b64(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }
}
