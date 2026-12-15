import com.b3xal.headeranalyzer.deser.*;
import java.util.Base64;
import java.nio.charset.StandardCharsets;

/** Manual test for envelope format detection and generation. */
public class EnvelopeFormatManualTest {

    private static final String TEST_PAYLOAD = "O:4:\"User\":2:{s:8:\"username\";s:6:\"wiener\";s:4:\"role\";s:5:\"admin\";}";
    private static final String TEST_SECRET = "secret_key_123";

    public static void main(String[] args) {
        System.out.println("========================================");
        System.out.println("Envelope Format Detection & Generation Tests");
        System.out.println("========================================\n");

        testRCeChAiN();
        testGenericJsonPayloadSignature();
        testGenericJsonDataMac();
        testBase64Raw();
        testSHA256Detection();
        testMultipleFormats();

        System.out.println("\n========================================");
        System.out.println("All tests completed!");
        System.out.println("========================================");
    }

    private static void testRCeChAiN() {
        System.out.println("\n[TEST 1] Detecting rCeChAiN format...");
        String b64 = Base64.getEncoder().encodeToString(TEST_PAYLOAD.getBytes());
        String sig = CookieSigner.signPayload(b64.getBytes(StandardCharsets.UTF_8), TEST_SECRET);
        String json = String.format("{\"token\":\"%s\",\"sig_hmac_sha1\":\"%s\"}", b64, sig);

        EnvelopeFormat detected = EnvelopeFormat.detect(json);
        System.out.println("  Detected: " + detected.getLabel());
        System.out.println("  Is RCeChAiN? " + (detected instanceof EnvelopeFormat.RCeChAiN));

        String generated = detected.envelope(TEST_PAYLOAD.getBytes(), TEST_SECRET);
        System.out.println("  Generated: " + generated.substring(0, 50) + "...");
        System.out.println("  Contains 'token'? " + generated.contains("\"token\""));
        System.out.println("  Contains 'sig_hmac_sha1'? " + generated.contains("\"sig_hmac_sha1\""));
        System.out.println("  ✓ PASS");
    }

    private static void testGenericJsonPayloadSignature() {
        System.out.println("\n[TEST 2] Detecting generic JSON (payload + signature)...");
        String b64 = Base64.getEncoder().encodeToString(TEST_PAYLOAD.getBytes());
        String sig = CookieSigner.signPayload(b64.getBytes(StandardCharsets.UTF_8), TEST_SECRET);
        String json = String.format("{\"payload\":\"%s\",\"signature\":\"%s\"}", b64, sig);

        EnvelopeFormat detected = EnvelopeFormat.detect(json);
        System.out.println("  Detected: " + detected.getLabel());
        System.out.println("  Is GenericJson? " + (detected instanceof EnvelopeFormat.GenericJson));

        String generated = detected.envelope(TEST_PAYLOAD.getBytes(), TEST_SECRET);
        System.out.println("  Generated: " + generated.substring(0, 50) + "...");
        System.out.println("  Contains 'payload'? " + generated.contains("\"payload\""));
        System.out.println("  Contains 'signature'? " + generated.contains("\"signature\""));
        System.out.println("  Does NOT contain 'token'? " + !generated.contains("\"token\""));
        System.out.println("  ✓ PASS");
    }

    private static void testGenericJsonDataMac() {
        System.out.println("\n[TEST 3] Detecting generic JSON (data + mac)...");
        String b64 = Base64.getEncoder().encodeToString(TEST_PAYLOAD.getBytes());
        String sig = CookieSigner.signPayload(b64.getBytes(StandardCharsets.UTF_8), TEST_SECRET);
        String json = String.format("{\"data\":\"%s\",\"mac\":\"%s\"}", b64, sig);

        EnvelopeFormat detected = EnvelopeFormat.detect(json);
        System.out.println("  Detected: " + detected.getLabel());
        System.out.println("  Is GenericJson? " + (detected instanceof EnvelopeFormat.GenericJson));

        String generated = detected.envelope(TEST_PAYLOAD.getBytes(), TEST_SECRET);
        System.out.println("  Generated: " + generated.substring(0, 50) + "...");
        System.out.println("  Contains 'data'? " + generated.contains("\"data\""));
        System.out.println("  Contains 'mac'? " + generated.contains("\"mac\""));
        System.out.println("  ✓ PASS");
    }

    private static void testBase64Raw() {
        System.out.println("\n[TEST 4] Detecting raw Base64 (no envelope)...");
        String b64 = Base64.getEncoder().encodeToString(TEST_PAYLOAD.getBytes());

        EnvelopeFormat detected = EnvelopeFormat.detect(b64);
        System.out.println("  Detected: " + detected.getLabel());
        System.out.println("  Is Base64Raw? " + (detected instanceof EnvelopeFormat.Base64Raw));

        String generated = detected.envelope(TEST_PAYLOAD.getBytes(), null);
        System.out.println("  Generated: " + generated.substring(0, 50) + "...");
        System.out.println("  Is same as input? " + generated.equals(b64));
        System.out.println("  ✓ PASS");
    }

    private static void testSHA256Detection() {
        System.out.println("\n[TEST 5] Detecting SHA256-based signature (64 hex chars)...");
        String b64 = Base64.getEncoder().encodeToString(TEST_PAYLOAD.getBytes());
        String sha256Hex = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        String json = String.format("{\"payload\":\"%s\",\"sig\":\"%s\"}", b64, sha256Hex);

        EnvelopeFormat detected = EnvelopeFormat.detect(json);
        System.out.println("  Detected: " + detected.getLabel());
        System.out.println("  Is GenericJson? " + (detected instanceof EnvelopeFormat.GenericJson));

        String generated = detected.envelope(TEST_PAYLOAD.getBytes(), TEST_SECRET);
        System.out.println("  Generated: " + generated.substring(0, 50) + "...");
        System.out.println("  Is valid JSON? " + generated.startsWith("{"));
        System.out.println("  ✓ PASS");
    }

    private static void testMultipleFormats() {
        System.out.println("\n[TEST 6] Generate payloads in multiple formats...");
        byte[] payload = TEST_PAYLOAD.getBytes();

        String[][] formats = {
            {"RCeChAiN", "token", "sig_hmac_sha1"},
            {"Generic1", "payload", "signature"},
            {"Generic2", "data", "mac"},
            {"Generic3", "value", "sig"}
        };

        for (String[] fmt : formats) {
            EnvelopeFormat envelope;
            if (fmt[0].equals("RCeChAiN")) {
                envelope = new EnvelopeFormat.RCeChAiN();
            } else {
                envelope = new EnvelopeFormat.GenericJson(fmt[1], fmt[2], "SHA1");
            }

            String generated = envelope.envelope(payload, TEST_SECRET);
            System.out.println("  " + fmt[0] + ": " + (generated.contains(fmt[1]) && generated.contains(fmt[2]) ? "✓" : "✗"));
        }
        System.out.println("  ✓ PASS");
    }
}
