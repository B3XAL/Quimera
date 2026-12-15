package com.b3xal.headeranalyzer.deser;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Bridges to the real, unmodified phpggc (ambionics, Apache-2.0, bundled as {@code phpggc.zip}
 * and credited in CREDITS.md), run with whatever PHP CLI is already installed on the analyst's
 * machine, exactly the way rCeChAiN's own {@code php_pre-built_gadget_chain.py} invokes it
 * ({@code phpggc <chain> exec '<command>'}). Unlike the Java path ({@link YsoserialBridge}, which
 * needs a child process ONLY because of JDK 17+ module encapsulation; the PHP interpreter itself
 * is not bundled, so this path only works if the analyst has {@code php} on PATH, phpggc is pure
 * PHP source with no compiled/native step, Apache-2.0 licensed so bundling its full 170+-chain
 * catalogue (not a hand-ported subset) is both legal and far more faithful than reimplementing
 * each framework's exact gadget shape in Java ever could be.
 */
public final class PhpGgcBridge {
    private PhpGgcBridge() {}

    private static final String RESOURCE_PATH = "/com/b3xal/headeranalyzer/deser/phpggc.zip";
    private static final long RUN_TIMEOUT_SECONDS = 15L;
    // phpggc's own -l listing table: "NAME<spaces>VERSION<spaces>TYPE<spaces>VECTOR<spaces>I".
    // Names are the first whitespace-delimited token of each data row; the header/separator rows
    // (and the leading "Gadget Chains"/blank lines) never match this (names always contain '/').
    private static final Pattern CHAIN_NAME_ROW = Pattern.compile("^(\\S+/\\S+)\\s+\\S");

    private static volatile Path extractedDir;
    private static volatile String phpBinary;

    public record BuildResult(byte[] bytes, String error) {
        public boolean ok() { return bytes != null; }
    }

    /** Every phpggc chain name (e.g. "Laravel/RCE1", "Monolog/RCE1"), sorted, or empty if PHP
     * isn't available or the bundled tool failed to extract/run (see {@link #lastError()}). */
    public static synchronized List<String> chainNames() {
        try {
            String php = phpBinary();
            if (php == null) { lastError = "PHP CLI not found on PATH (install e.g. apt install php-cli)"; return List.of(); }
            Path dir = extractedDir();
            SubprocessRunner.Result result = SubprocessRunner.run(
                    List.of(php, dir.resolve("phpggc").toString(), "-l"), RUN_TIMEOUT_SECONDS);
            if (result.exitCode() != 0) {
                lastError = result.stderr().isEmpty() ? "phpggc -l exited " + result.exitCode() : result.firstStderrLine();
                return List.of();
            }
            List<String> names = new ArrayList<>();
            for (String line : new String(result.stdout(), java.nio.charset.StandardCharsets.UTF_8).split("\n")) {
                var m = CHAIN_NAME_ROW.matcher(line);
                if (m.find()) names.add(m.group(1));
            }
            names.sort(String::compareTo);
            lastError = null;
            return List.copyOf(names);
        } catch (Exception ex) {
            lastError = ex.getMessage();
            return List.of();
        }
    }

    private static volatile String lastError;
    public static String lastError() { return lastError; }

    /** Builds the named chain with {@code function}/{@code parameter} (phpggc's own two-argument
     * shape for its RCE: Function Call chains, e.g. {@code exec} / the shell command, the same
     * pair rCeChAiN always passes). Chains of a different type (File read/write/delete, SSRF,
     * SQLi, ...) expect a different argument shape; phpggc's own usage error explains which when
     * this one doesn't match, shown verbatim to the analyst rather than guessed at here. Output is
     * raw PHP {@code serialize()} bytes, never base64/URL-encoded (that happens in
     * {@link PayloadEncoder} to match the original cookie's own transport). */
    public static BuildResult build(String chainName, String function, String parameter) {
        try {
            String php = phpBinary();
            if (php == null) return new BuildResult(null, "PHP CLI not found on PATH (install e.g. apt install php-cli)");
            Path dir = extractedDir();
            SubprocessRunner.Result result = SubprocessRunner.run(
                    List.of(php, dir.resolve("phpggc").toString(), chainName, function, parameter),
                    RUN_TIMEOUT_SECONDS);
            if (!result.ok()) {
                return new BuildResult(null, result.stderr().isEmpty()
                        ? "phpggc exited " + result.exitCode() : result.firstStderrLine());
            }
            return new BuildResult(result.stdout(), null);
        } catch (Exception ex) {
            return new BuildResult(null, ex.getMessage());
        }
    }

    private static synchronized String phpBinary() {
        if (phpBinary != null) return phpBinary;
        for (String candidate : List.of("php", "/usr/bin/php", "/usr/local/bin/php", "php.exe")) {
            try {
                SubprocessRunner.Result r = SubprocessRunner.run(List.of(candidate, "-v"), 5L);
                if (r.exitCode() == 0) { phpBinary = candidate; return phpBinary; }
            } catch (Exception ignored) { /* try the next candidate */ }
        }
        return null;
    }

    private static synchronized Path extractedDir() throws IOException {
        if (extractedDir != null) return extractedDir;
        Path dir = Files.createTempDirectory("quimera-phpggc-");
        try (InputStream in = PhpGgcBridge.class.getResourceAsStream(RESOURCE_PATH)) {
            if (in == null) throw new IOException("Bundled resource missing: " + RESOURCE_PATH);
            try (ZipInputStream zip = new ZipInputStream(in)) {
                ZipEntry entry;
                while ((entry = zip.getNextEntry()) != null) {
                    Path out = dir.resolve(entry.getName()).normalize();
                    if (!out.startsWith(dir)) continue; // reject any zip-slip entry
                    if (entry.isDirectory()) { Files.createDirectories(out); continue; }
                    Files.createDirectories(out.getParent());
                    Files.copy(zip, out, StandardCopyOption.REPLACE_EXISTING);
                }
            }
        }
        File entryPoint = dir.resolve("phpggc").toFile();
        entryPoint.setExecutable(true);
        extractedDir = dir;
        return dir;
    }

    /** Delete the extracted phpggc working directory, if one was created. Called on extension
     * unload so no temp files survive after Burp closes the extension (BApp clean-unload). */
    public static synchronized void cleanup() {
        Path dir = extractedDir;
        extractedDir = null;
        if (dir == null) return;
        try (var paths = Files.walk(dir)) {
            paths.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) { }
            });
        } catch (IOException ignored) {
            // Best-effort temp cleanup; a leftover temp dir must never surface as an error.
        }
    }
}
