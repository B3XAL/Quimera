package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.util.JsonUtil;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Offline inspection of the PASETO envelope. Signatures and authentication tags are unverified. */
record PasetoToken(String version, String purpose, List<String> claimNames) {
    private static final Pattern SEGMENT = Pattern.compile("[A-Za-z0-9_-]++");
    private static final Pattern CLAIM_NAME = Pattern.compile("[A-Za-z0-9_.:-]{1,64}");
    private static final int MAX_TOKEN_LENGTH = 16_384;

    static PasetoToken parse(String token) {
        if (token == null || token.length() > MAX_TOKEN_LENGTH
                || !(token.startsWith("v1.") || token.startsWith("v2.")
                || token.startsWith("v3.") || token.startsWith("v4."))) return null;
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3 && parts.length != 4) return null;
        if (!parts[1].equals("local") && !parts[1].equals("public")) return null;
        try {
            byte[] payload = decode(parts[2]);
            if (parts.length == 4) decode(parts[3]);
            if (parts[1].equals("local")) {
                int overhead = switch (parts[0]) {
                    case "v1", "v3" -> 80; // 32-byte nonce, 48-byte tag
                    case "v2" -> 40;       // 24-byte nonce, 16-byte tag
                    default -> 64;         // v4: 32-byte nonce, 32-byte tag
                };
                return payload.length > overhead ? new PasetoToken(parts[0], parts[1], List.of()) : null;
            }
            int signatureSize = switch (parts[0]) {
                case "v1" -> 256;
                case "v3" -> 96;
                default -> 64; // Ed25519 for v2 and v4
            };
            if (payload.length <= signatureSize || payload.length - signatureSize > 8_192) return null;
            String json = StandardCharsets.UTF_8.newDecoder()
                    .decode(ByteBuffer.wrap(payload, 0, payload.length - signatureSize)).toString();
            if (!(JsonUtil.parse(json, 16) instanceof Map<?, ?> claims)) return null;
            List<String> names = claims.keySet().stream().map(String.class::cast)
                    .filter(name -> CLAIM_NAME.matcher(name).matches()).limit(12).toList();
            return new PasetoToken(parts[0], parts[1], names);
        } catch (IllegalArgumentException | CharacterCodingException | IndexOutOfBoundsException ignored) {
            return null;
        }
    }

    private static byte[] decode(String segment) {
        if (!SEGMENT.matcher(segment).matches()) throw new IllegalArgumentException("Invalid Base64url segment");
        byte[] decoded = Base64.getUrlDecoder().decode(segment);
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(decoded).equals(segment)) {
            throw new IllegalArgumentException("Non-canonical Base64url segment");
        }
        return decoded;
    }
}
