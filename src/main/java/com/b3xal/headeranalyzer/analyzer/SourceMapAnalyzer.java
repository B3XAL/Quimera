package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.model.Confidence;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.Severity;
import com.b3xal.headeranalyzer.util.JsonUtil;

import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Separates map references in delivered assets from map content actually observed in traffic. */
final class SourceMapAnalyzer {
    private static final Set<String> SCRIPT_TYPES = Set.of(
            "application/javascript", "application/x-javascript", "text/javascript", "text/ecmascript",
            "application/ecmascript");
    private static final int MAX_INLINE_ENCODED = 700_000;
    private static final String SPEC = "https://tc39.es/ecma426/2024/#sec-linking-through-inline-annotations";
    private static final Pattern ANNOTATION = Pattern.compile("sourceMappingURL[ \\t]*=[ \\t]*(\\S++)");
    private static final Pattern INLINE_DATA = Pattern.compile(
            "data:application/json(?:;charset=utf-8)?(;base64)?,([^#]++)",
            Pattern.CASE_INSENSITIVE);

    private SourceMapAnalyzer() {}

    static List<HeaderFinding> analyzeAnnotation(String contentType, int statusCode, String body,
                                                 boolean includeReference) {
        if (statusCode < 200 || statusCode >= 300 || statusCode == 206 || body == null
                || contentType == null) return List.of();
        String mime = contentType.split(";", 2)[0].strip().toLowerCase(Locale.ROOT);
        boolean css = mime.equals("text/css");
        if ((!css && !SCRIPT_TYPES.contains(mime)) || !body.contains("sourceMappingURL")) return List.of();

        // Inspect only a final source-map annotation. Arbitrary data URIs and strings in
        // the program are outside this check, and there is no remote resource fetching.
        int end = body.length();
        while (end > 0 && Character.isWhitespace(body.charAt(end - 1))) end--;
        int lineStart = Math.max(body.lastIndexOf('\n', end - 1), body.lastIndexOf('\r', end - 1)) + 1;
        if (body.startsWith("*/", end - 2)) {
            lineStart = Math.max(lineStart, Math.max(
                    body.lastIndexOf("/*#", end - 1), body.lastIndexOf("/*@", end - 1)));
        }
        if (end - lineStart > MAX_INLINE_ENCODED + 100) return List.of();
        String line = body.substring(lineStart, end).stripLeading();
        String annotation;
        if ((line.startsWith("/*#") || line.startsWith("/*@")) && line.endsWith("*/")) {
            annotation = line.substring(3, line.length() - 2).strip();
        } else if (!css && (line.startsWith("//#") || line.startsWith("//@"))) {
            annotation = line.substring(3).stripLeading();
        } else {
            return List.of();
        }
        var directive = ANNOTATION.matcher(annotation);
        if (!directive.matches()) return List.of();
        String target = directive.group(1);
        if (!target.regionMatches(true, 0, "data:", 0, 5)) {
            return includeReference ? referencedMap(target) : List.of();
        }
        var match = INLINE_DATA.matcher(target);
        if (!match.matches() || match.end(2) - match.start(2) > MAX_INLINE_ENCODED) return List.of();
        try {
            String encoded = match.group(2);
            ByteBuffer decoded = match.group(1) == null ? decodeDataUrl(encoded)
                    : ByteBuffer.wrap(Base64.getDecoder().decode(encoded));
            String json = StandardCharsets.UTF_8.newDecoder().decode(decoded).toString();
            if (!(JsonUtil.parse(json, 16) instanceof Map<?, ?> map) || !isSourceMap(map)
                    || !(map.get("sourcesContent") instanceof List<?> content)
                    || content.size() != ((List<?>) map.get("sources")).size()
                    || content.stream().anyMatch(value -> value != null && !(value instanceof String))) {
                return List.of();
            }
            List<?> sources = (List<?>) map.get("sources");
            int count = embeddedSourceCount(content);
            if (count == 0) return List.of();
            List<String> fileExamples = new java.util.ArrayList<>();
            for (int i = 0; i < content.size() && fileExamples.size() < 5; i++) {
                if (!(content.get(i) instanceof String source) || source.isBlank()
                        || !(sources.get(i) instanceof String path) || path.isBlank()) continue;
                String safe = path.substring(0, Math.min(180, path.length())).replaceAll("[\\p{Cc}\\p{Cf}]", "?");
                fileExamples.add(safe + (path.length() > 180 ? "..." : ""));
            }
            return List.of(new HeaderFinding(
                    "Inline source map exposes embedded source content",
                    "(inline source map)", "sourceMappingURL",
                    "The delivered asset includes an inline source map with original source text. "
                            + "Clients who can load this asset can recover those files. "
                            + "The finding confirms source disclosure, but does not establish that the source contains secrets. "
                            + "Review whether this source should be distributed and disable inline source maps "
                            + "for builds where the original code should remain private.",
                    "Final sourceMappingURL annotation contains " + count + " embedded source "
                            + (count == 1 ? "file." : "files.")
                            + (fileExamples.isEmpty() ? "" : "\nEmbedded source paths (up to 5):\n"
                            + String.join("\n", fileExamples)),
                    Severity.LOW, Confidence.CERTAIN, HeaderFinding.Category.INFORMATION_DISCLOSURE, SPEC));
        } catch (IllegalArgumentException | CharacterCodingException | IndexOutOfBoundsException ignored) {
            return List.of();
        }
    }

    private static ByteBuffer decodeDataUrl(String encoded) {
        ByteBuffer bytes = ByteBuffer.allocate(encoded.length());
        for (int i = 0; i < encoded.length(); i++) {
            char c = encoded.charAt(i);
            if (c == '%') {
                bytes.put((byte) HexFormat.fromHexDigits(encoded, i + 1, i + 3));
                i += 2;
            } else if (c <= 127) {
                bytes.put((byte) c);
            } else {
                throw new IllegalArgumentException("Data URL characters must be ASCII or percent-encoded");
            }
        }
        return bytes.flip();
    }

    private static List<HeaderFinding> referencedMap(String target) {
        if (target.length() > 1_024) return List.of();
        try {
            URI reference = URI.create(target);
            String scheme = reference.getScheme();
            String path = reference.getPath();
            if (reference.getUserInfo() != null || reference.getFragment() != null || path == null
                    || !path.toLowerCase(Locale.ROOT).endsWith(".map")
                    || (scheme != null && (!Set.of("http", "https").contains(scheme.toLowerCase(Locale.ROOT))
                    || reference.getHost() == null))) return List.of();
            return List.of(new HeaderFinding(
                    "Source map referenced by asset", "(source map annotation)", target,
                    "The delivered asset names a separate source-map file. Review whether the reference is "
                            + "intended. This observation does not establish whether the file is accessible.",
                    "Final sourceMappingURL annotation: " + target, Severity.INFORMATION, Confidence.CERTAIN,
                    HeaderFinding.Category.INFORMATION_DISCLOSURE, SPEC));
        } catch (IllegalArgumentException ignored) {
            return List.of();
        }
    }

    static List<HeaderFinding> analyze(String rawUrl, int statusCode, String body) {
        if (statusCode < 200 || statusCode >= 300 || !isMapPath(rawUrl) || body == null || body.isBlank()) {
            return List.of();
        }

        try {
            Object parsed = JsonUtil.parse(body.trim());
            if (!(parsed instanceof Map<?, ?> map) || !isSourceMap(map)) return List.of();

            int sourceCount = ((List<?>) map.get("sources")).size();
            int embeddedSourceCount = embeddedSourceCount(map.get("sourcesContent"));
            String evidence = "Accessible source map response: " + sourceCount + " source"
                    + (sourceCount == 1 ? "" : "s")
                    + (embeddedSourceCount > 0 ? "; " + embeddedSourceCount + " embedded source file"
                    + (embeddedSourceCount == 1 ? "" : "s") : "");
            if (embeddedSourceCount > 0) {
                return List.of(new HeaderFinding(
                        "Public source map exposes embedded source content",
                        "(source map response)", String.valueOf(sourceCount),
                        "A publicly accessible, valid source map includes sourcesContent, allowing clients to " +
                                "reconstruct original source files. Review the embedded source for secrets and " +
                                "internal implementation details, then remove the map from production or restrict it.",
                        evidence, Severity.MEDIUM, Confidence.CERTAIN,
                        HeaderFinding.Category.INFORMATION_DISCLOSURE,
                        "https://developer.mozilla.org/en-US/docs/Tools/Debugger/How_to/Use_a_source_map"));
            }
            return List.of(new HeaderFinding(
                    "Public source map accessible",
                    "(source map response)", String.valueOf(sourceCount),
                    "A valid source map is publicly accessible. It reveals original source paths and mappings; " +
                            "verify whether the map is intended to be published and whether its source files " +
                            "contain sensitive implementation details.",
                    evidence, Severity.LOW, Confidence.CERTAIN,
                    HeaderFinding.Category.INFORMATION_DISCLOSURE,
                    "https://developer.mozilla.org/en-US/docs/Tools/Debugger/How_to/Use_a_source_map"));
        } catch (RuntimeException ignored) {
            // A .map-looking URL is not sufficient evidence; malformed or oversized JSON is ignored.
            return List.of();
        }
    }

    private static boolean isMapPath(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) return false;
        try {
            String path = URI.create(rawUrl).getPath();
            return path != null && path.toLowerCase(Locale.ROOT).endsWith(".map");
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    private static boolean isSourceMap(Map<?, ?> map) {
        Object version = map.get("version");
        Object sources = map.get("sources");
        Object mappings = map.get("mappings");
        return version instanceof Number n && n.doubleValue() == 3
                && sources instanceof List<?> list && !list.isEmpty()
                && list.stream().allMatch(source -> source == null || source instanceof String)
                && mappings instanceof String;
    }

    private static int embeddedSourceCount(Object sourcesContent) {
        if (!(sourcesContent instanceof List<?> list)) return 0;
        return (int) list.stream().filter(value -> value instanceof String s && !s.isBlank()).count();
    }
}
