package com.b3xal.headeranalyzer.deser;

import org.junit.Test;
import static org.junit.Assert.*;
import java.util.Base64;
import java.nio.charset.StandardCharsets;

/** Test envelope format detection and generation for PHP serialized payloads. */
public class EnvelopeFormatTest {

    private static final String TEST_PAYLOAD = "O:4:\"User\":2:{s:8:\"username\";s:6:\"wiener\";s:4:\"role\";s:5:\"admin\";}";
    private static final String TEST_SECRET = "secret_key_123";

    @Test
    public void testDetectRCeChAiN() {
        String b64 = Base64.getEncoder().encodeToString(TEST_PAYLOAD.getBytes());
        String sig = CookieSigner.signPayload(b64.getBytes(StandardCharsets.UTF_8), TEST_SECRET);
        String json = String.format("{\"token\":\"%s\",\"sig_hmac_sha1\":\"%s\"}", b64, sig);

        EnvelopeFormat detected = EnvelopeFormat.detect(json);
        assertTrue("Should detect rCeChAiN format", detected instanceof EnvelopeFormat.RCeChAiN);

        // Verify generation produces valid output
        String generated = detected.envelope(TEST_PAYLOAD.getBytes(), TEST_SECRET);
        assertTrue("Generated should be JSON", generated.startsWith("{"));
        assertTrue("Generated should contain token field", generated.contains("\"token\""));
        assertTrue("Generated should contain sig field", generated.contains("\"sig_hmac_sha1\""));
    }

    @Test
    public void testDetectGenericJsonPayloadSignature() {
        String b64 = Base64.getEncoder().encodeToString(TEST_PAYLOAD.getBytes());
        String sig = CookieSigner.signPayload(b64.getBytes(StandardCharsets.UTF_8), TEST_SECRET);
        // Laravel-style: payload + signature
        String json = String.format("{\"payload\":\"%s\",\"signature\":\"%s\"}", b64, sig);

        EnvelopeFormat detected = EnvelopeFormat.detect(json);
        assertTrue("Should detect generic JSON format", detected instanceof EnvelopeFormat.GenericJson);

        // Verify generation preserves field names
        String generated = detected.envelope(TEST_PAYLOAD.getBytes(), TEST_SECRET);
        assertTrue("Generated should contain 'payload' field", generated.contains("\"payload\""));
        assertTrue("Generated should contain 'signature' field", generated.contains("\"signature\""));
        assertFalse("Should NOT contain 'token' field", generated.contains("\"token\""));
    }

    @Test
    public void testDetectGenericJsonDataMac() {
        String b64 = Base64.getEncoder().encodeToString(TEST_PAYLOAD.getBytes());
        String sig = CookieSigner.signPayload(b64.getBytes(StandardCharsets.UTF_8), TEST_SECRET);
        // Generic: data + mac
        String json = String.format("{\"data\":\"%s\",\"mac\":\"%s\"}", b64, sig);

        EnvelopeFormat detected = EnvelopeFormat.detect(json);
        assertTrue("Should detect data/mac format", detected instanceof EnvelopeFormat.GenericJson);

        String generated = detected.envelope(TEST_PAYLOAD.getBytes(), TEST_SECRET);
        assertTrue("Generated should contain 'data' field", generated.contains("\"data\""));
        assertTrue("Generated should contain 'mac' field", generated.contains("\"mac\""));
    }

    @Test
    public void testDetectBase64Raw() {
        String b64 = Base64.getEncoder().encodeToString(TEST_PAYLOAD.getBytes());

        EnvelopeFormat detected = EnvelopeFormat.detect(b64);
        assertTrue("Should detect base64 raw format", detected instanceof EnvelopeFormat.Base64Raw);

        // No signature when no secret
        String generated = detected.envelope(TEST_PAYLOAD.getBytes(), null);
        assertEquals("Should return plain base64", b64, generated);
    }

    @Test
    public void testDetectSHA256Signature() {
        String b64 = Base64.getEncoder().encodeToString(TEST_PAYLOAD.getBytes());
        // SHA256 hex is 64 chars
        String sha256Hex = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        String json = String.format("{\"payload\":\"%s\",\"sig\":\"%s\"}", b64, sha256Hex);

        EnvelopeFormat detected = EnvelopeFormat.detect(json);
        assertTrue("Should detect SHA256-based format", detected instanceof EnvelopeFormat.GenericJson);
        // Check that algorithm was detected as SHA256
        EnvelopeFormat.GenericJson generic = (EnvelopeFormat.GenericJson) detected;
        // We can't directly check algorithm, but we can verify generation works
        String generated = generic.envelope(TEST_PAYLOAD.getBytes(), TEST_SECRET);
        assertTrue("Generated should still be valid JSON", generated.startsWith("{"));
    }

    @Test
    public void testGenerateMultipleFormats() {
        byte[] payload = TEST_PAYLOAD.getBytes();

        // Test all major formats
        EnvelopeFormat[] formats = {
            new EnvelopeFormat.RCeChAiN(),
            new EnvelopeFormat.Base64Raw(),
            new EnvelopeFormat.GenericJson("payload", "signature", "SHA1"),
            new EnvelopeFormat.GenericJson("data", "mac", "SHA1"),
            new EnvelopeFormat.GenericJson("value", "sig", "SHA256")
        };

        for (EnvelopeFormat fmt : formats) {
            String withSecret = fmt.envelope(payload, TEST_SECRET);
            String withoutSecret = fmt.envelope(payload, null);

            assertNotNull("Generation should not return null", withSecret);
            assertNotNull("Generation without secret should not return null", withoutSecret);
            assertTrue("Generated should not be empty", !withSecret.isEmpty());
            assertTrue("Generated without secret should not be empty", !withoutSecret.isEmpty());
        }
    }

    @Test
    public void testRoundTripDetectionAndGeneration() {
        // Create a payload in generic format
        String b64 = Base64.getEncoder().encodeToString(TEST_PAYLOAD.getBytes());
        String sig = CookieSigner.signPayload(b64.getBytes(StandardCharsets.UTF_8), TEST_SECRET);
        String originalJson = String.format("{\"payload\":\"%s\",\"sig\":\"%s\"}", b64, sig);

        // Detect format
        EnvelopeFormat detected = EnvelopeFormat.detect(originalJson);
        assertTrue("Should detect format", detected != null);

        // Generate new envelope with same payload and secret
        String regenerated = detected.envelope(TEST_PAYLOAD.getBytes(), TEST_SECRET);

        // Both should be valid JSON with same payload
        assertTrue("Original should be JSON", originalJson.startsWith("{"));
        assertTrue("Regenerated should be JSON", regenerated.startsWith("{"));

        // Extract base64 from both
        assertTrue("Both should contain base64 payload", regenerated.contains(b64));
    }
}
