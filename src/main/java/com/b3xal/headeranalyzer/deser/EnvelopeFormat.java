package com.b3xal.headeranalyzer.deser;

import java.util.Base64;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.Matcher;
import java.nio.charset.StandardCharsets;

/** Detected envelope structure for a serialized PHP payload with optional signature. */
public abstract class EnvelopeFormat {
    private final String label;

    protected EnvelopeFormat(String label) {
        this.label = label;
    }

    public String getLabel() { return label; }
    public abstract String envelope(byte[] payload, String secret);
    public abstract boolean matches(String value);

    /** rCeChAiN standard: {"token":"<base64>","sig_hmac_sha1":"<hex>"} */
    public static class RCeChAiN extends EnvelopeFormat {
        public RCeChAiN() { super("JSON (rCeChAiN)"); }
        @Override public String envelope(byte[] payload, String secret) {
            return CookieSigner.envelope(payload, secret);
        }
        @Override public boolean matches(String value) {
            return value.startsWith("{") && value.contains("\"token\"") && value.contains("sig_hmac_sha1");
        }
    }

    /** Raw Base64, no envelope */
    public static class Base64Raw extends EnvelopeFormat {
        public Base64Raw() { super("Base64 (raw, no signature)"); }
        @Override public String envelope(byte[] payload, String secret) {
            return Base64.getEncoder().encodeToString(payload);
        }
        @Override public boolean matches(String value) {
            if (value.startsWith("{") || value.contains(":")) return false;
            try { Base64.getDecoder().decode(value); return true; } catch (Exception ex) { return false; }
        }
    }

    /** Base64 + hex signature concatenated with colon: <b64>:<hex_sig> */
    public static class Base64HexConcat extends EnvelopeFormat {
        public Base64HexConcat() { super("Base64:HexSig concatenated"); }
        @Override public String envelope(byte[] payload, String secret) {
            String b64 = Base64.getEncoder().encodeToString(payload);
            if (secret == null || secret.isEmpty()) return b64;
            String sig = CookieSigner.signPayload(Base64.getEncoder().encodeToString(payload).getBytes(), secret);
            return sig != null ? b64 + ":" + sig : b64;
        }
        @Override public boolean matches(String value) {
            if (!value.contains(":")) return false;
            String[] parts = value.split(":", 2);
            if (parts.length != 2) return false;
            try {
                Base64.getDecoder().decode(parts[0]);
                if (!parts[1].matches("[0-9a-f]{40}")) return false;
                return true;
            } catch (Exception ex) { return false; }
        }
    }

    /** Generic JSON with payload + signature: auto-detects field names and algorithm */
    public static class GenericJson extends EnvelopeFormat {
        private String payloadField;
        private String signatureField;
        private String algorithm = "SHA1";

        public GenericJson(String payloadField, String signatureField, String algorithm) {
            super("JSON (generic: " + payloadField + " + " + signatureField + ")");
            this.payloadField = payloadField;
            this.signatureField = signatureField;
            this.algorithm = algorithm != null ? algorithm : "SHA1";
        }

        @Override public String envelope(byte[] payload, String secret) {
            String b64 = Base64.getEncoder().encodeToString(payload);
            if (secret == null || secret.isEmpty()) return String.format("{\"%s\":\"%s\"}", payloadField, b64);
            String sig = signPayload(b64.getBytes(StandardCharsets.UTF_8), secret, algorithm);
            if (sig == null) return String.format("{\"%s\":\"%s\"}", payloadField, b64);
            return String.format("{\"%s\":\"%s\",\"%s\":\"%s\"}", payloadField, b64, signatureField, sig);
        }

        @Override public boolean matches(String value) {
            return false; // This is only used after detection
        }

        private String signPayload(byte[] data, String secret, String algo) {
            return CookieSigner.signPayload(data, secret, algo);
        }
    }

    /** Auto-detect format from a cookie value. */
    public static EnvelopeFormat detect(String value) {
        if (value == null || value.isEmpty()) return new RCeChAiN();

        // Try specific formats first
        RCeChAiN rcechain = new RCeChAiN();
        if (rcechain.matches(value)) return rcechain;

        Base64Raw base64raw = new Base64Raw();
        if (base64raw.matches(value)) return base64raw;

        Base64HexConcat concat = new Base64HexConcat();
        if (concat.matches(value)) return concat;

        // Try generic JSON detection
        if (value.startsWith("{") && value.endsWith("}")) {
            GenericJson generic = detectGenericJson(value);
            if (generic != null) return generic;
        }

        return new RCeChAiN();
    }

    private static GenericJson detectGenericJson(String value) {
        // Pattern: {"fieldA":"base64_value","fieldB":"hex_signature"}
        // Try to find pairs of fields where one looks like Base64 and one like hex
        Pattern fieldPattern = Pattern.compile("\"([^\"]+)\":\"([^\"]+)\"");
        Matcher matcher = fieldPattern.matcher(value);

        java.util.List<Map.Entry<String, String>> fields = new java.util.ArrayList<>();
        while (matcher.find()) {
            fields.add(java.util.Map.entry(matcher.group(1), matcher.group(2)));
        }

        if (fields.size() != 2) return null;

        String field1Name = fields.get(0).getKey();
        String field1Value = fields.get(0).getValue();
        String field2Name = fields.get(1).getKey();
        String field2Value = fields.get(1).getValue();

        boolean isField1Base64 = isBase64(field1Value);
        boolean isField2Base64 = isBase64(field2Value);
        boolean isField1Hex = isHexSignature(field1Value);
        boolean isField2Hex = isHexSignature(field2Value);

        if (isField1Base64 && isField2Hex) {
            return new GenericJson(field1Name, field2Name, CookieSigner.detectAlgorithm(field2Value));
        }
        if (isField2Base64 && isField1Hex) {
            return new GenericJson(field2Name, field1Name, CookieSigner.detectAlgorithm(field1Value));
        }

        return null;
    }

    private static boolean isBase64(String value) {
        try {
            Base64.getDecoder().decode(value);
            return true;
        } catch (Exception ex) {
            return false;
        }
    }

    private static boolean isHexSignature(String value) {
        return value.matches("[0-9a-f]{40,128}"); // SHA1(40), SHA256(64), SHA512(128)
    }
}
