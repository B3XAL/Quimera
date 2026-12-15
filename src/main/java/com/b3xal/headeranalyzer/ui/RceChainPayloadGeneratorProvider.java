package com.b3xal.headeranalyzer.ui;

import burp.api.montoya.intruder.PayloadGenerator;
import burp.api.montoya.intruder.PayloadGeneratorProvider;
import burp.api.montoya.intruder.AttackConfiguration;

/**
 * Registers rCeChAiN payload generator with Burp Intruder.
 */
public class RceChainPayloadGeneratorProvider implements PayloadGeneratorProvider {

    @Override
    public String displayName() {
        return "rCeChAiN Gadgets";
    }

    @Override
    public PayloadGenerator providePayloadGenerator(AttackConfiguration attackConfiguration) {
        // Always return a fresh generator, it will return end() if no payloads are set
        return new RceChainPayloadGenerator();
    }
}
