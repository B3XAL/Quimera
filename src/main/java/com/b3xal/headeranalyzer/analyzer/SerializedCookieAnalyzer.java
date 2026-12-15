package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.model.Confidence;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.Severity;
import com.b3xal.headeranalyzer.config.CookiesAndAuthConfig;
import com.b3xal.headeranalyzer.util.JsonUtil;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.GZIPInputStream;
import java.util.regex.Pattern;

/**
 * Identifies serialized data in cookies without deserializing it. The detector only examines
 * byte signatures and text grammar, and follows a small, bounded set of transport layers.
 */
public final class SerializedCookieAnalyzer {
    private SerializedCookieAnalyzer() {}

    private static final int MAX_INPUT = 262_144;
    private static final int MAX_OUTPUT = 262_144;
    private static final int MAX_DEPTH = 6;
    private static final int MAX_NODES = 200;
    private static final int MAX_TRANSFORMS = 3;
    private static final Pattern HEX = Pattern.compile("[0-9a-fA-F]{4,}");
    private static final Pattern PHP_NULL_OR_SCALAR = Pattern.compile(
            "^(?:N;|b:[01];|[rRi]:-?[0-9]{1,19};|d:-?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+)(?:[Ee][+-]?[0-9]+)?;)$");
    private static final Pattern PHP_STRING = Pattern.compile("(?s)^s:[0-9]{1,9}:\"(?:[^\"\\\\]|\\\\.)*\";$");
    private static final Pattern PHP_ARRAY = Pattern.compile("(?s)^a:[0-9]{1,9}:\\{.*}$");
    private static final Pattern PHP_OBJECT = Pattern.compile(
            "(?s)^[OC]:[0-9]{1,9}:\"[^\"\\r\\n]{1,1024}\":[0-9]{1,9}:\\{.*}$");

    public record Evidence(String format, String path, List<String> layers) {}

    public static boolean isSerializedCookieFinding(HeaderFinding finding) {
        return finding.category == HeaderFinding.Category.AUTH
                && ("Set-Cookie".equalsIgnoreCase(finding.headerName) || "Cookie".equalsIgnoreCase(finding.headerName))
                && finding.issueName.startsWith("Serialized ")
                && finding.issueName.contains(" data observed in cookie: ");
    }

    /** The (format, cookie name) encoded in a serialized-cookie finding's {@code issueName}, or
     * {@code null} if the finding isn't one (see {@link #isSerializedCookieFinding}). Parses the
     * exact string {@link #analyze} builds, kept in sync with it deliberately rather than widening
     * {@link HeaderFinding} with fields only this one analyzer's callers need (the active oracle
     * probe and the rCeChAiN exploitation dialog). */
    public record FindingInfo(String format, String cookieName) {}

    public static FindingInfo parseFinding(HeaderFinding finding) {
        if (!isSerializedCookieFinding(finding)) return null;
        String rest = finding.issueName.substring("Serialized ".length());
        int marker = rest.indexOf(" data observed in cookie: ");
        if (marker < 0) return null;
        return new FindingInfo(rest.substring(0, marker), rest.substring(marker + " data observed in cookie: ".length()));
    }

    public static List<HeaderFinding> analyze(String cookieName, String rawValue, String sourceHeader,
                                              CookiesAndAuthConfig config) {
        if (!config.serializedCookieDetectionEnabled) return List.of();
        List<Evidence> evidence = extract(rawValue);
        List<HeaderFinding> out = new ArrayList<>();
        for (Evidence item : evidence) {
            if (!formatEnabled(item.format(), config)) continue;
            out.add(new HeaderFinding(
                    "Serialized " + item.format() + " data observed in cookie: " + cookieName,
                    sourceHeader, rawValue,
                    "The cookie contains data matching the " + item.format() + " serialization format. " +
                            "This passive result identifies data representation only; it does not establish " +
                            "that the server deserializes untrusted data or that code execution is possible.",
                    describeEvidence(cookieName, sourceHeader, item),
                    Severity.INFORMATION, Confidence.FIRM, HeaderFinding.Category.AUTH,
                    "https://cwe.mitre.org/data/definitions/502.html"));
        }
        return out;
    }

    private static String describeEvidence(String cookieName, String sourceHeader, Evidence item) {
        String source = "Cookie".equalsIgnoreCase(sourceHeader) ? "Request" : "Response";
        String location = "$".equals(item.path()) ? "" : " at JSON path " + item.path();
        String description = source + " cookie '" + cookieName + "' contains "
                + item.format() + " data" + location + ".";
        if (item.layers().isEmpty()) return description + " No decoding needed.";

        List<String> steps = item.layers().stream().map(layer -> switch (layer) {
            case "URL percent-decoding" -> "undo URL encoding";
            case "gzip" -> "decompress gzip";
            default -> "decode " + layer;
        }).toList();
        return description + " To read the data, " + String.join(", then ", steps) + ".";
    }

    private static boolean formatEnabled(String format, CookiesAndAuthConfig config) {
        return switch (format) {
            case "PHP serialized" -> config.phpSerializedCookieDetectionEnabled;
            case "Java Object Serialization" -> config.javaSerializedCookieDetectionEnabled;
            case "Ruby Marshal" -> config.rubySerializedCookieDetectionEnabled;
            default -> false;
        };
    }

    public static List<Evidence> extract(String rawValue) {
        if (rawValue == null || rawValue.isBlank() || rawValue.length() > MAX_INPUT) return List.of();
        State state = new State();
        inspectText(stripQuotes(rawValue.trim()), "$", List.of(), 0, 0, state);
        return List.copyOf(state.evidence);
    }

    private static final class State {
        int nodes;
        final Set<String> visited = new HashSet<>();
        final List<Evidence> evidence = new ArrayList<>();
        void add(String format, String path, List<String> layers) {
            Evidence result = new Evidence(format, path, List.copyOf(layers));
            if (!evidence.contains(result)) evidence.add(result);
        }
    }

    private static void inspectText(String text, String path, List<String> layers, int depth, int transforms, State state) {
        if (text == null || text.isBlank() || text.length() > MAX_INPUT || depth > MAX_DEPTH
                || transforms > MAX_TRANSFORMS || state.nodes++ >= MAX_NODES) return;
        String value = text.trim();
        String key = "T|" + depth + "|" + transforms + "|" + value;
        if (!state.visited.add(key)) return;
        if (looksLikePhpSerialized(value)) state.add("PHP serialized", path, layers);

        Object json = parseJson(value);
        if (json != null) {
            walkJson(json, path, layers, depth + 1, transforms, state);
            return;
        }
        if (transforms == MAX_TRANSFORMS) return;
        if (value.indexOf('%') >= 0) {
            try {
                String decoded = URLDecoder.decode(value, StandardCharsets.UTF_8);
                if (!decoded.equals(value)) inspectText(decoded, path, append(layers, "URL percent-decoding"), depth, transforms + 1, state);
            } catch (IllegalArgumentException ignored) { }
        }
        decodeBase64(value, false, path, layers, depth, transforms, state);
        if (value.indexOf('-') >= 0 || value.indexOf('_') >= 0)
            decodeBase64(value, true, path, layers, depth, transforms, state);
        if (value.length() % 2 == 0 && HEX.matcher(value).matches()) {
            inspectBytes(HexFormat.of().parseHex(value), path, append(layers, "hexadecimal"),
                    depth, transforms + 1, state);
        }
    }

    private static void decodeBase64(String value, boolean urlSafe, String path, List<String> layers,
                                     int depth, int transforms, State state) {
        if (value.length() < 4 || value.matches(".*\\s+.*")) return;
        try {
            int rem = value.length() % 4;
            if (rem == 1) return;
            String padded = value + "=".repeat((4 - rem) % 4);
            byte[] bytes = (urlSafe ? Base64.getUrlDecoder() : Base64.getDecoder()).decode(padded);
            inspectBytes(bytes, path, append(layers, urlSafe ? "Base64URL" : "Base64"), depth, transforms + 1, state);
        } catch (IllegalArgumentException ignored) { }
    }

    private static void inspectBytes(byte[] bytes, String path, List<String> layers, int depth, int transforms, State state) {
        if (bytes.length == 0 || bytes.length > MAX_OUTPUT || depth > MAX_DEPTH || state.nodes++ >= MAX_NODES) return;
        if (bytes.length >= 4 && (bytes[0] & 0xff) == 0xac && (bytes[1] & 0xff) == 0xed
                && bytes[2] == 0 && bytes[3] == 5) state.add("Java Object Serialization", path, layers);
        if (bytes.length >= 3 && (bytes[0] & 0xff) == 4 && (bytes[1] & 0xff) == 8 && isRubyMarshalTypeTag(bytes[2]))
            state.add("Ruby Marshal", path, layers);
        if (transforms < MAX_TRANSFORMS && bytes.length >= 2 && (bytes[0] & 0xff) == 0x1f && (bytes[1] & 0xff) == 0x8b) {
            byte[] unzipped = gunzipBounded(bytes);
            if (unzipped != null) inspectBytes(unzipped, path, append(layers, "gzip"), depth, transforms + 1, state);
        }
        String text = new String(bytes, StandardCharsets.UTF_8);
        if (text.indexOf('\uFFFD') < 0) inspectText(text, path, layers, depth, transforms, state);
    }

    private static byte[] gunzipBounded(byte[] input) {
        try (GZIPInputStream gzip = new GZIPInputStream(new ByteArrayInputStream(input));
             ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            for (int read; (read = gzip.read(buffer)) != -1;) {
                if (output.size() + read > MAX_OUTPUT) return null;
                output.write(buffer, 0, read);
            }
            return output.toByteArray();
        } catch (IOException ignored) { return null; }
    }

    private static void walkJson(Object value, String path, List<String> layers, int depth, int transforms, State state) {
        if (depth > MAX_DEPTH || state.nodes++ >= MAX_NODES) return;
        if (value instanceof String text) { inspectText(text, path, layers, depth, transforms, state); return; }
        if (value instanceof List<?> list) for (int i = 0; i < list.size(); i++) walkJson(list.get(i), path + "[" + i + "]", layers, depth + 1, transforms, state);
        if (value instanceof Map<?, ?> map) for (Map.Entry<?, ?> entry : map.entrySet()) {
            String key = String.valueOf(entry.getKey());
            String next = key.matches("[A-Za-z_$][A-Za-z0-9_$-]*") ? path + "." + key : path + "[" + JsonUtil.write(key) + "]";
            walkJson(entry.getValue(), next, layers, depth + 1, transforms, state);
        }
    }

    private static Object parseJson(String text) {
        if (text.length() < 2 || !((text.startsWith("{") && text.endsWith("}")) || (text.startsWith("[") && text.endsWith("]")))) return null;
        try { return JsonUtil.parse(text); } catch (RuntimeException ignored) { return null; }
    }
    // Ruby Marshal's version bytes (04 08) are only 2 bytes, far too short on their own to avoid
    // matching arbitrary decoded blobs by chance (the original bug the user flagged). The very
    // next byte is always a type tag in the Marshal format (docs.ruby-lang.org/en/master/
    // marshal_rdoc.html): requiring it to be one of the real tags cuts that false-positive rate
    // sharply while still accepting every gadget chain rCeChAiN/Metasploit/ysoserial-equivalent
    // tooling actually produces (objects are tagged 'o'/'I'/'u'/'U'/'C'/'e', not just containers).
    private static final Set<Byte> RUBY_MARSHAL_TYPE_TAGS = Set.of(
            (byte) '0', (byte) 'T', (byte) 'F', (byte) 'i', (byte) 'l', (byte) 'f', (byte) '"',
            (byte) ':', (byte) ';', (byte) '[', (byte) '{', (byte) '}', (byte) 'I', (byte) 'C',
            (byte) 'M', (byte) 'U', (byte) 'S', (byte) 'e', (byte) 'o', (byte) 'c', (byte) 'm',
            (byte) 'u', (byte) '@');

    private static boolean isRubyMarshalTypeTag(byte tag) {
        return RUBY_MARSHAL_TYPE_TAGS.contains(tag);
    }

    private static boolean looksLikePhpSerialized(String value) {
        if (PHP_NULL_OR_SCALAR.matcher(value).matches()) return true;
        if (PHP_STRING.matcher(value).matches()) return phpStringLengthConsistent(value);
        if (PHP_ARRAY.matcher(value).matches()) return true;
        if (PHP_OBJECT.matcher(value).matches()) return phpObjectNameLengthConsistent(value);
        return false;
    }

    // PHP's serialize() format is unambiguous specifically BECAUSE the declared length is exact
    // (the string body is "whatever N bytes follow", not escape-delimited), so any real serialized
    // string has len == declared. A random string that merely happens to start with `s:<n>:"` and
    // end with `";` (plausible noise after unwrapping an arbitrary Base64/hex blob) will usually
    // fail this, tightening the match without a full serialize() parser.
    private static boolean phpStringLengthConsistent(String value) {
        int firstColon = value.indexOf(':');
        int secondColon = value.indexOf(':', firstColon + 1);
        int firstQuote = value.indexOf('"', secondColon);
        if (firstColon < 0 || secondColon < 0 || firstQuote < 0 || !value.endsWith("\";")) return false;
        Long declared = parseLength(value.substring(firstColon + 1, secondColon));
        if (declared == null) return false;
        String content = value.substring(firstQuote + 1, value.length() - 2);
        return content.getBytes(StandardCharsets.UTF_8).length == declared;
    }

    // Same idea for the class-name length prefix in O:<n>:"<name>":... / C:<n>:"<name>":...
    private static boolean phpObjectNameLengthConsistent(String value) {
        int firstColon = value.indexOf(':');
        int secondColon = value.indexOf(':', firstColon + 1);
        int firstQuote = value.indexOf('"', secondColon);
        int secondQuote = firstQuote < 0 ? -1 : value.indexOf('"', firstQuote + 1);
        if (firstColon < 0 || secondColon < 0 || firstQuote < 0 || secondQuote < 0) return false;
        Long declared = parseLength(value.substring(firstColon + 1, secondColon));
        if (declared == null) return false;
        String name = value.substring(firstQuote + 1, secondQuote);
        return name.getBytes(StandardCharsets.UTF_8).length == declared;
    }

    private static Long parseLength(String digits) {
        try { return Long.parseLong(digits); } catch (NumberFormatException ignored) { return null; }
    }
    private static List<String> append(List<String> value, String layer) { List<String> out = new ArrayList<>(value); out.add(layer); return out; }
    private static String stripQuotes(String value) { return value.length() > 1 && value.startsWith("\"") && value.endsWith("\"") ? value.substring(1, value.length() - 1) : value; }
}
