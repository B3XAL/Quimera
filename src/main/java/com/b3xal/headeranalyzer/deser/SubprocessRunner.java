package com.b3xal.headeranalyzer.deser;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Runs a short-lived gadget-generator child process ({@code java -jar ysoserial-all.jar ...},
 * {@code php phpggc ...}) and captures stdout/stderr, shared by {@link YsoserialBridge} and
 * {@link PhpGgcBridge} so the deadlock-avoidance (concurrent draining, see {@link #drain}) and
 * timeout handling is written once.
 */
final class SubprocessRunner {
    private SubprocessRunner() {}

    record Result(int exitCode, byte[] stdout, String stderr) {
        boolean ok() { return exitCode == 0 && stdout.length > 0; }
        String firstStderrLine() {
            int nl = stderr.indexOf('\n');
            return nl < 0 ? stderr : stderr.substring(0, nl);
        }
    }

    static Result run(List<String> command, long timeoutSeconds) throws IOException, InterruptedException {
        Process process = new ProcessBuilder(command).start();
        var stdout = new ByteArrayOutputStream();
        var stderr = new ByteArrayOutputStream();
        // Draining stdout and stderr on separate threads avoids the classic pipe-buffer deadlock:
        // a child that fills the OTHER stream's buffer while this thread blocks reading the first
        // one never gets unblocked. A payload can be several KB, well past the default pipe
        // buffer, and a failing run can write a full stack trace to stderr just as easily.
        Thread outReader = drain(process.getInputStream(), stdout);
        Thread errReader = drain(process.getErrorStream(), stderr);
        boolean finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS);
        if (!finished) {
            process.destroyForcibly();
            return new Result(-1, new byte[0], "process timed out after " + timeoutSeconds + "s");
        }
        outReader.join(2_000);
        errReader.join(2_000);
        return new Result(process.exitValue(), stdout.toByteArray(), stderr.toString(StandardCharsets.UTF_8).strip());
    }

    private static Thread drain(InputStream in, ByteArrayOutputStream out) {
        Thread t = new Thread(() -> {
            try { in.transferTo(out); } catch (IOException ignored) { }
        }, "quimera-gadget-process-drain");
        t.setDaemon(true);
        t.start();
        return t;
    }
}
