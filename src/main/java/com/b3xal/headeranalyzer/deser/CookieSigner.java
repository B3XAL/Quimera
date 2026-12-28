package com.b3xal.headeranalyzer.deser;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * HMAC signing over a serialized gadget payload. Auto-detects algorithm (SHA1/SHA256/SHA512)
 * based on signature length, or uses explicit algorithm parameter.
 */
public final class CookieSigner {
    private CookieSigner() {}

    /** Computes HMAC signature using the specified algorithm. Auto-detects algorithm from
     * signature length if algorithm is null. */
    public static String signPayload(byte[] payload, String secret, String algorithm) {
        if (secret == null || secret.isEmpty()) return null;

        String algoName = algorithm != null ? "HMAC" + algorithm.toUpperCase() : "HmacSHA1";
        try {
            byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);
            Mac mac = Mac.getInstance(algoName);
            mac.init(new SecretKeySpec(secretBytes, 0, secretBytes.length, algoName));
            byte[] signature = mac.doFinal(payload);
            return toHex(signature);
        } catch (Exception ex) {
            return null;
        }
    }

    /** Computes HMAC-SHA1 signature (backward compatibility). */
    public static String signPayload(byte[] payload, String secret) {
        return signPayload(payload, secret, "SHA1");
    }

    /** Auto-detect algorithm from signature hex length. */
    public static String detectAlgorithm(String hexSignature) {
        if (hexSignature == null) return "SHA1";
        int len = hexSignature.length();
        if (len == 40) return "SHA1";      // 160 bits / 4 = 40 hex chars
        if (len == 64) return "SHA256";    // 256 bits / 4 = 64 hex chars
        if (len == 128) return "SHA512";   // 512 bits / 4 = 128 hex chars
        return "SHA1";                      // default fallback
    }

    /** rCeChAiN envelope: {@code {"token": "<base64 payload>", "sig_hmac_sha1": "<hex signature>"}},
     * or just the base64 token if {@code secret} is null. Signatures the BASE64-encoded token,
     * matching rCeChAiN's own php_pre-built_gadget_chain.py exactly. */
    public static String envelope(byte[] payload, String secret) {
        String b64 = Base64.getEncoder().encodeToString(payload);
        if (secret == null || secret.isEmpty()) return b64;
        String sig = signPayload(b64.getBytes(StandardCharsets.UTF_8), secret, "SHA1");
        if (sig == null) return b64; // fallback: no signing
        return String.format("{\"token\":\"%s\",\"sig_hmac_sha1\":\"%s\"}", b64, sig);
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
