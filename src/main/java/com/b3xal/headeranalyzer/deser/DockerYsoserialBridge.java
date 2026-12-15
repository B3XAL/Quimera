package com.b3xal.headeranalyzer.deser;

import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Bridges to b3xal/ysoserial-cannon Docker image for gadget generation.
 * Parses output to extract individual payloads per gadget name.
 */
public final class DockerYsoserialBridge {
    private DockerYsoserialBridge() {}

    private static final long BUILD_TIMEOUT_SECONDS = 30L;

    public record BuildResult(byte[] bytes, String error) {
        public boolean ok() { return bytes != null; }
    }

    public record PayloadEntry(String gadgetName, String base64Payload) {}

    /** All ysoserial payload names, extracted from Docker output */
    public static List<String> payloadNames(String command) {
        try {
            String output = runDocker(command);
            List<String> names = new ArrayList<>();
            Pattern pattern = Pattern.compile("\\[\\+\\]\\s+Generating\\s+(\\w+)\\s+payload");
            Matcher matcher = pattern.matcher(output);
            while (matcher.find()) {
                names.add(matcher.group(1));
            }
            return names;
        } catch (Exception ex) {
            return List.of();
        }
    }

    /** Generate payload for a specific gadget via Docker */
    public static BuildResult build(String gadgetName, String command) {
        try {
            // Run Docker to generate ALL payloads, then extract the one we want
            String allOutput = runDocker(command);

            // Parse output to find payloads
            List<PayloadEntry> payloads = parsePayloads(allOutput);

            // Find the payload matching our gadget name
            for (PayloadEntry entry : payloads) {
                if (entry.gadgetName.equalsIgnoreCase(gadgetName)) {
                    // Decode Base64 to raw bytes
                    byte[] bytes = Base64.getDecoder().decode(entry.base64Payload);
                    return new BuildResult(bytes, null);
                }
            }

            // Not found
            return new BuildResult(null, "Gadget " + gadgetName + " not found in Docker output");
        } catch (Exception ex) {
            return new BuildResult(null, ex.getMessage());
        }
    }

    private static String runDocker(String command) throws Exception {
        List<String> cmd = new ArrayList<>();
        cmd.add("docker");
        cmd.add("run");
        cmd.add("--rm");
        cmd.add("b3xal/ysoserial-cannon");
        cmd.add("-b64");
        cmd.add("-c");
        cmd.add(command);

        SubprocessRunner.Result result = SubprocessRunner.run(cmd, BUILD_TIMEOUT_SECONDS);
        if (!result.ok()) {
            throw new Exception(result.firstStderrLine());
        }
        return new String(result.stdout());
    }

    private static List<PayloadEntry> parsePayloads(String output) {
        List<PayloadEntry> results = new ArrayList<>();

        // Pattern: [+] Generating XXX payload ...\n followed by base64
        // Look for patterns like: "Generating CommonsCollections4 payload" followed by base64 starting with "rO0A"
        String[] lines = output.split("\n");
        String currentGadget = null;

        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();

            // Check if this is a "Generating" line
            if (line.contains("Generating") && line.contains("payload")) {
                // Extract gadget name: "Generating XXX payload"
                Pattern p = Pattern.compile("Generating\\s+(\\w+)\\s+payload");
                Matcher m = p.matcher(line);
                if (m.find()) {
                    currentGadget = m.group(1);
                }
            }
            // Check if this line is a base64 payload (starts with rO0A for Java serial, H4 for others)
            else if ((line.startsWith("rO0A") || line.startsWith("H4")) && currentGadget != null) {
                // This is the payload for the current gadget
                results.add(new PayloadEntry(currentGadget, line));
                currentGadget = null;
            }
        }

        return results;
    }
}
