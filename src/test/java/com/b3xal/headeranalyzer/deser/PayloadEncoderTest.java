package com.b3xal.headeranalyzer.deser;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.zip.GZIPInputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

/**
 * A forged payload has to survive the exact transport chain the original cookie used and come back
 * out byte-identical once the target reverses it. These round-trip the encoder against a manual
 * decode that mirrors what a server does, with gzipped (binary) inner content so any lossy charset
 * step would corrupt the stream and fail {@link GZIPInputStream}, exactly the failure that made
 * generated gadgets unusable before.
 */
class PayloadEncoderTest {

    private static byte[] serializedLikeBlob(int size) {
        byte[] b = new byte[size];
        new Random(42).nextBytes(b);
        b[0] = (byte) 0xac; b[1] = (byte) 0xed; b[2] = 0; b[3] = 5; // Java serialization magic
        return b;
    }

    /** Reverse the layer chain the way a target would: outer-to-inner, undoing each layer. */
    private static byte[] decode(String value, List<String> layers) throws Exception {
        byte[] cur = value.getBytes(StandardCharsets.ISO_8859_1);
        for (String layer : layers) {
            switch (layer) {
                case "URL percent-decoding" -> cur = URLDecoder
                        .decode(new String(cur, StandardCharsets.ISO_8859_1), StandardCharsets.ISO_8859_1)
                        .getBytes(StandardCharsets.ISO_8859_1);
                case "Base64" -> cur = Base64.getDecoder().decode(new String(cur, StandardCharsets.ISO_8859_1));
                case "Base64URL" -> cur = Base64.getUrlDecoder().decode(new String(cur, StandardCharsets.ISO_8859_1));
                case "hexadecimal" -> cur = HexFormat.of().parseHex(new String(cur, StandardCharsets.ISO_8859_1));
                case "gzip" -> cur = gunzip(cur);
                default -> { /* leave as-is */ }
            }
        }
        return cur;
    }

    private static byte[] gunzip(byte[] in) throws Exception {
        try (GZIPInputStream gz = new GZIPInputStream(new ByteArrayInputStream(in));
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            for (int r; (r = gz.read(buf)) != -1; ) out.write(buf, 0, r);
            return out.toByteArray();
        }
    }

    private void assertRoundTrips(List<String> layers) throws Exception {
        byte[] raw = serializedLikeBlob(3597);
        String encoded = PayloadEncoder.wrapLikeOriginal(raw, layers);
        assertArrayEquals(raw, decode(encoded, layers), "layers=" + layers);
    }

    @Test
    void gzipBase64UrlChainRoundTrips() throws Exception {
        // The PortSwigger-style cookie: URL(Base64(gzip(serialized))).
        assertRoundTrips(List.of("URL percent-decoding", "Base64", "gzip"));
    }

    @Test
    void base64GzipChainRoundTrips() throws Exception {
        assertRoundTrips(List.of("Base64", "gzip"));
    }

    @Test
    void urlInsideBase64OverGzipRoundTrips() throws Exception {
        // Exotic ordering where URL encoding lands directly on the gzip bytes; used to throw / corrupt.
        assertRoundTrips(List.of("Base64", "URL percent-decoding", "gzip"));
    }

    @Test
    void base64UrlAndHexChainsRoundTrip() throws Exception {
        assertRoundTrips(List.of("Base64"));
        assertRoundTrips(List.of("URL percent-decoding", "Base64URL", "gzip"));
        assertRoundTrips(List.of("hexadecimal", "gzip"));
    }
}
