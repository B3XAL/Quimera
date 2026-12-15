package com.b3xal.headeranalyzer.ui;

import burp.api.montoya.intruder.GeneratedPayload;
import burp.api.montoya.intruder.IntruderInsertionPoint;
import burp.api.montoya.intruder.PayloadGenerator;
import burp.api.montoya.core.ByteArray;

/**
 * Custom payload generator for rCeChAiN: feeds the pre-generated gadget payloads into Intruder.
 *
 * The dialog publishes the current payload set via {@link #setPayloads}; each generator INSTANCE
 * (one per Intruder attack, see {@link RceChainPayloadGeneratorProvider}) snapshots that set at
 * construction and walks its OWN index. Sharing a single static index across attacks meant a
 * re-run started already exhausted and returned {@link GeneratedPayload#end()} on the very first
 * call, which Burp's engine dereferenced into a NullPointerException ({@code GeneratedPayload
 * .value()} is null for end()). A per-instance snapshot always starts at the first real payload.
 */
public class RceChainPayloadGenerator implements PayloadGenerator {
    private static volatile java.util.List<String> publishedPayloads = java.util.List.of();

    private final java.util.List<String> payloads;
    private int index = 0;

    public RceChainPayloadGenerator() {
        this.payloads = publishedPayloads; // immutable snapshot (see setPayloads)
    }

    /** Publish the payload set the next Intruder attack will consume. */
    public static void setPayloads(java.util.List<String> payloads) {
        publishedPayloads = (payloads == null) ? java.util.List.of() : java.util.List.copyOf(payloads);
    }

    public static boolean isEmpty() {
        return publishedPayloads.isEmpty();
    }

    @Override
    public GeneratedPayload generatePayloadFor(IntruderInsertionPoint insertionPoint) {
        // Skip blank entries rather than ending on them, so one empty slot can't truncate the run.
        while (index < payloads.size()) {
            String payload = payloads.get(index++);
            if (payload != null && !payload.isEmpty()) {
                byte[] bytes = payload.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                return GeneratedPayload.payload(ByteArray.byteArray(bytes));
            }
        }
        return GeneratedPayload.end();
    }

    public static void reset() {
        publishedPayloads = java.util.List.of();
    }
}
