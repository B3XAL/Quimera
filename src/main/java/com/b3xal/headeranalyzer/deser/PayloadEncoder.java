package com.b3xal.headeranalyzer.deser;

import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.zip.GZIPOutputStream;

/**
 * Re-wraps freshly generated gadget bytes in the SAME transport layers
 * {@link com.b3xal.headeranalyzer.analyzer.SerializedCookieAnalyzer} recorded for the original
 * cookie (its {@code Evidence.layers()}, in unwrap order), so a forged cookie re-enters the target
 * through the identical decode path the real one did instead of guessing at an encoding. Layers
 * are recorded outer-to-inner as they were peeled during detection; re-wrapping therefore applies
 * them innermost-first, i.e. in reverse.
 */
public final class PayloadEncoder {
    private PayloadEncoder() {}

    public static String wrapLikeOriginal(byte[] raw, List<String> layers) {
        // Carry the payload as bytes through every layer. Text-producing layers (Base64/hex/URL)
        // emit ASCII, which we hold as ISO-8859-1 bytes: that charset is a 1:1 byte<->char map, so
        // converting back and forth never loses or alters a byte. This is what keeps a gzipped
        // gadget intact no matter where a URL layer lands relative to Base64; a UTF-8 round-trip
        // over binary would silently corrupt it and the payload would stop round-tripping on the
        // target. `isText` tracks whether the current bytes are already a transport-safe string.
        byte[] cur = raw;
        boolean isText = false;
        for (int i = layers.size() - 1; i >= 0; i--) {
            switch (layers.get(i)) {
                case "gzip" -> { cur = gzip(cur); isText = false; }
                case "Base64" -> { cur = Base64.getEncoder().encodeToString(cur).getBytes(StandardCharsets.ISO_8859_1); isText = true; }
                case "Base64URL" -> { cur = Base64.getUrlEncoder().withoutPadding().encodeToString(cur).getBytes(StandardCharsets.ISO_8859_1); isText = true; }
                case "hexadecimal" -> { cur = java.util.HexFormat.of().formatHex(cur).getBytes(StandardCharsets.ISO_8859_1); isText = true; }
                case "URL percent-decoding" -> {
                    cur = URLEncoder.encode(new String(cur, StandardCharsets.ISO_8859_1), StandardCharsets.ISO_8859_1)
                            .getBytes(StandardCharsets.ISO_8859_1);
                    isText = true;
                }
                default -> { /* unknown layer label: leave as-is rather than guess */ }
            }
        }
        // A cookie value must be text: if no text layer ran (or the outermost layer is gzip), fall
        // back to Base64 so the result is still transportable rather than raw binary.
        return isText ? new String(cur, StandardCharsets.ISO_8859_1) : Base64.getEncoder().encodeToString(cur);
    }

    private static byte[] gzip(byte[] input) {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try (GZIPOutputStream gzip = new GZIPOutputStream(out)) { gzip.write(input); }
            return out.toByteArray();
        } catch (Exception ex) {
            return input;
        }
    }
}
