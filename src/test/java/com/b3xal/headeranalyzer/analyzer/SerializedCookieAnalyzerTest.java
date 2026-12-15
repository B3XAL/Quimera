package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.config.QuimeraSettings;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SerializedCookieAnalyzerTest {
    @Test void identifies_hexadecimal_cookies_without_reporting_plain_hex_values() {
        var config = new QuimeraSettings().cookiesAndAuthConfig();
        for (String header : List.of("Cookie", "Set-Cookie")) {
            var findings = SerializedCookieAnalyzer.analyze("state", "ACED0005740003616263", header, config);
            assertEquals(1, findings.size());
            assertTrue(findings.getFirst().issueName.contains("Java Object Serialization"));
            assertTrue(findings.getFirst().evidence.contains("decode hexadecimal"));
        }
        assertTrue(SerializedCookieAnalyzer.extract("aced123401").isEmpty());
        assertTrue(SerializedCookieAnalyzer.extract("aced000").isEmpty());
        assertTrue(SerializedCookieAnalyzer.extract("deadbeefcafebabe").isEmpty());
    }

    @Test void identifies_php_java_and_ruby_signatures_without_executing_them() {
        assertFormat("a:1:{s:4:\"user\";s:3:\"bob\";}", "PHP serialized");
        assertFormat(Base64.getEncoder().encodeToString(new byte[]{(byte) 0xac, (byte) 0xed, 0, 5, 0x74}), "Java Object Serialization");
        assertFormat(Base64.getEncoder().encodeToString(new byte[]{4, 8, 0x5b, 0}), "Ruby Marshal");
    }

    @Test void identifies_each_format_through_supported_transport_layers() throws Exception {
        assertFormat(URLEncoder.encode("s:3:\"bob\";", StandardCharsets.UTF_8), "PHP serialized");
        assertFormat(Base64.getUrlEncoder().withoutPadding().encodeToString(
                "a:0:{}".getBytes(StandardCharsets.UTF_8)), "PHP serialized");
        assertFormat(Base64.getEncoder().encodeToString(gzip(new byte[]{(byte) 0xac, (byte) 0xed, 0, 5, 0x74})),
                "Java Object Serialization");
        assertFormat(Base64.getUrlEncoder().withoutPadding().encodeToString(gzip(new byte[]{4, 8, 0x5b, 0})),
                "Ruby Marshal");
    }

    @Test void identifies_nested_url_base64_gzip_php_and_reports_every_layer() throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(output)) {
            gzip.write("O:4:\"User\":0:{}".getBytes(StandardCharsets.UTF_8));
        }
        String encoded = URLEncoder.encode(Base64.getEncoder().encodeToString(output.toByteArray()), StandardCharsets.UTF_8);
        List<SerializedCookieAnalyzer.Evidence> evidence = SerializedCookieAnalyzer.extract("{\"state\":\"" + encoded + "\"}");
        assertEquals(1, evidence.size());
        assertEquals("$.state", evidence.get(0).path());
        assertEquals(List.of("URL percent-decoding", "Base64", "gzip"), evidence.get(0).layers());
        var finding = SerializedCookieAnalyzer.analyze("session", "{\"state\":\"" + encoded + "\"}", "Cookie",
                new QuimeraSettings().cookiesAndAuthConfig()).getFirst();
        assertEquals("Request cookie 'session' contains PHP serialized data at JSON path $.state. "
                + "To read the data, undo URL encoding, then decode Base64, then decompress gzip.", finding.evidence);
    }

    @Test void does_not_report_gzip_or_base64_without_a_valid_serialization_signature() {
        assertTrue(SerializedCookieAnalyzer.extract("H4sIAAAAAAAA").isEmpty());
        assertTrue(SerializedCookieAnalyzer.extract("cmFuZG9tLXByZWZpeC10ZXh0").isEmpty());
        assertTrue(SerializedCookieAnalyzer.extract("a:1:{").isEmpty());
        assertTrue(SerializedCookieAnalyzer.extract("O:4:\"User\"").isEmpty());
        assertTrue(SerializedCookieAnalyzer.extract("s:3:\"bob\"").isEmpty());
    }

    @Test void integrates_with_set_cookie_analysis() {
        String cookie = "state=" + Base64.getEncoder().encodeToString(new byte[]{4, 8, 0x5b, 0})
                + "; Secure; HttpOnly";
        assertTrue(CookieAnalyzer.analyze(cookie, "example.test", new QuimeraSettings().cookiesAndAuthConfig())
                .stream().anyMatch(f -> f.issueName.equals("Serialized Ruby Marshal data observed in cookie: state")));
    }

    @Test void respects_master_and_per_format_passive_detection_controls() {
        String cookie = "state=" + Base64.getEncoder().encodeToString(new byte[]{4, 8, 0x5b, 0})
                + "; Secure; HttpOnly";
        QuimeraSettings settings = new QuimeraSettings();
        settings.setRubySerializedCookieDetectionEnabled(false);
        assertTrue(CookieAnalyzer.analyze(cookie, "example.test", settings.cookiesAndAuthConfig()).stream()
                .noneMatch(f -> f.issueName.startsWith("Serialized ")));
        settings.setRubySerializedCookieDetectionEnabled(true);
        settings.setSerializedCookieDetectionEnabled(false);
        assertTrue(CookieAnalyzer.analyze(cookie, "example.test", settings.cookiesAndAuthConfig()).stream()
                .noneMatch(f -> f.issueName.startsWith("Serialized ")));
    }

    @Test void passiveCategoriesIndependentlyControlNewHttpFindings() {
        var settings = new QuimeraSettings();
        var engine = new HeaderAnalysisEngine(new RuleStore(null), settings);
        var headers = java.util.Map.of("Set-Cookie", "state=BAhbAA==; HttpOnly", "Server", "nginx/1.2.3");
        settings.setPassiveGroups(java.util.Set.of(QuimeraSettings.PassiveGroup.SERIALIZATION));
        var result = engine.analyze("https://example.test/", headers);
        assertEquals(1, result.findings.size());
        assertTrue(result.findings.get(0).issueName.contains("Ruby Marshal"));
        assertTrue(result.techFindings.isEmpty());
        settings.setPassiveGroups(java.util.Set.of(QuimeraSettings.PassiveGroup.COOKIES));
        var cookies = engine.analyze("https://example.test/", headers);
        assertTrue(cookies.findings.stream().anyMatch(f -> f.issueName.contains("Secure flag")));
        assertTrue(cookies.findings.stream().noneMatch(f -> f.issueName.contains("Ruby Marshal")));
        settings.setPassiveGroups(java.util.Set.of());
        assertTrue(engine.analyze("https://example.test/", headers).findings.isEmpty());
    }

    // Regression for the false-positive the user flagged: Ruby Marshal's version bytes (04 08) are
    // only 2 bytes, far too short to avoid matching arbitrary decoded blobs by chance. A third byte
    // that isn't a real Marshal type tag must no longer be reported.
    @Test void rejects_ruby_marshal_with_invalid_type_tag_after_magic_bytes() {
        assertTrue(SerializedCookieAnalyzer.extract(
                Base64.getEncoder().encodeToString(new byte[]{4, 8, (byte) 0xff, 0})).isEmpty());
        assertTrue(SerializedCookieAnalyzer.extract(
                Base64.getEncoder().encodeToString(new byte[]{4, 8, 'z', 0})).isEmpty());
        // but a real type tag (array '[', object 'o', string '"') still reports.
        assertFormat(Base64.getEncoder().encodeToString(new byte[]{4, 8, 'o', 0}), "Ruby Marshal");
        assertFormat(Base64.getEncoder().encodeToString(new byte[]{4, 8, '"', 0}), "Ruby Marshal");
    }

    // Regression: PHP serialize()'s length prefix is exact (the parser trusts it instead of
    // scanning for a delimiter), so a real payload's declared length always matches its actual
    // content length. Noise that merely looks like s:N:"..."; or O:N:"name":... with a wrong N
    // must no longer be reported.
    @Test void rejects_php_string_and_object_with_mismatched_length_prefix() {
        assertTrue(SerializedCookieAnalyzer.extract("s:10:\"bob\";").isEmpty());
        assertTrue(SerializedCookieAnalyzer.extract("O:10:\"User\":0:{}").isEmpty());
        assertFormat("s:3:\"bob\";", "PHP serialized");
        assertFormat("O:4:\"User\":0:{}", "PHP serialized");
    }

    private static void assertFormat(String value, String format) {
        assertTrue(SerializedCookieAnalyzer.extract(value).stream().anyMatch(e -> e.format().equals(format)));
    }

    private static byte[] gzip(byte[] input) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(output)) { gzip.write(input); }
        return output.toByteArray();
    }
}
