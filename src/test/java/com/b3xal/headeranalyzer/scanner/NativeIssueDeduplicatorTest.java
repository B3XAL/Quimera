package com.b3xal.headeranalyzer.scanner;

import com.b3xal.headeranalyzer.analyzer.HeaderAnalysisEngine;
import com.b3xal.headeranalyzer.model.UrlAnalysisResult;
import com.b3xal.headeranalyzer.model.Confidence;
import com.b3xal.headeranalyzer.model.HeaderFinding;
import com.b3xal.headeranalyzer.model.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NativeIssueDeduplicatorTest {
    @Test
    void secondClaimOfTheSameHostAndTitleIsRejected() {
        String host = "dedup-test-host-1.example";
        String title = "HTTP cache key disclosed through debug response";
        assertTrue(NativeIssueDeduplicator.first(host, title));
        assertFalse(NativeIssueDeduplicator.first(host, title));
    }

    /** Regression: NativeProbeIssuePublisher used to claim the exact same (host, title) key as
     * HeaderPassiveScanner's independent, synchronous publishing path. HeaderPassiveScanner fires
     * on ordinary traffic and is always faster than an active probe (several sequential requests),
     * so it claimed the slot first with whatever incidental evidence it happened to see (e.g. a
     * 404 to an endpoint that discloses the cache key unconditionally), permanently blocking the
     * probe's own, actively-verified 200-status evidence for a completely different URL from ever
     * reaching native Issues under the same title. The "active-probe::" prefix namespaces the two
     * apart so neither can starve the other. */
    @Test
    void activeProbeNamespaceDoesNotCollideWithPlainPassiveClaim() {
        String host = "dedup-test-host-2.example";
        String title = "HTTP cache key disclosed through debug response";

        assertTrue(NativeIssueDeduplicator.first(host, title),
                "passive scanner claims the plain key first, as it does in practice");
        assertTrue(NativeIssueDeduplicator.first(host, "active-probe::" + title),
                "the active probe's own namespaced key must still succeed afterward");
    }

    @Test
    void nativeProbeIdentityPreservesQueryString() {
        UrlAnalysisResult result = new UrlAnalysisResult(
                "https://example.test/post", "example.test", "/post?postId=4",
                List.of(), Map.of());
        assertTrue(NativeProbeIssuePublisher.affectedUrl(result).endsWith("/post?postId=4"));
    }

    @Test
    void nativeProbeIdentityDoesNotDoubleEncodePathOrQuery() {
        UrlAnalysisResult result = new UrlAnalysisResult(
                "https://example.test/a%2Fb", "example.test", "/a%2Fb?q=a%20b&url=%2Fhome",
                List.of(), Map.of());
        org.junit.jupiter.api.Assertions.assertEquals("https://example.test/a%2Fb?q=a%20b&url=%2Fhome",
                NativeProbeIssuePublisher.affectedUrl(result));
    }

    @Test
    void scannerConsolidationKeepsSameTitleOnDifferentUrls() {
        String title = "HTTP cache key disclosed through debug response";
        assertFalse(HeaderPassiveScanner.sameIssueInstance(
                title, "https://example.test/academyLabHeader",
                title, "https://example.test/post?postId=1"));
        assertTrue(HeaderPassiveScanner.sameIssueInstance(
                title, "https://example.test/post?postId=1",
                title, "https://example.test/post?postId=1"));
    }

    @Test
    void credentialedHttpCorsObservationDeduplicatesByNormalizedEndpointAndOrigin() {
        String endpoint = "https://cors-dedup.example.test/account?user=1";
        HeaderFinding finding = new HeaderFinding(
                "CORS allows a plaintext HTTP same-domain subdomain with credentials: http://stock.cors-dedup.example.test",
                "Access-Control-Allow-Origin", "http://stock.cors-dedup.example.test", "", "",
                Severity.HIGH, Confidence.CERTAIN, HeaderFinding.Category.SECURITY_MISCONFIGURED);

        assertTrue(NativeCorsObservationPublisher.first(endpoint, finding));
        assertFalse(NativeCorsObservationPublisher.first(endpoint, finding));
        assertFalse(NativeCorsObservationPublisher.first(
                "https://CORS-DEDUP.example.test:443/account?user=1#fragment", finding));
        assertTrue(NativeCorsObservationPublisher.first(
                "https://cors-dedup.example.test/account?user=2", finding));
        assertTrue(NativeCorsObservationPublisher.first(
                "https://cors-dedup.example.test:80/account?user=1", finding));
        assertTrue(NativeCorsObservationPublisher.first(
                "https://cors-dedup.example.test/%61ccount?user=1", finding));
    }

    @Test
    void passiveCorsIssueKeepsItsIdentityWhenTheInventoryLearnsAboutTheOrigin() {
        String endpoint = "https://inventory-dedup.example.test/account";
        String origin = "http://stock.inventory-dedup.example.test";
        HeaderFinding initial = corsObservation(origin, false);
        HeaderFinding enriched = corsObservation(origin, true);

        assertTrue(NativeCorsObservationPublisher.first(endpoint, initial));
        assertFalse(NativeCorsObservationPublisher.first(endpoint, enriched));
        assertEquals(NativeCorsObservationPublisher.nativeTitle(initial),
                NativeCorsObservationPublisher.nativeTitle(enriched));
        assertTrue(NativeCorsObservationPublisher.first(endpoint,
                corsObservation("http://alt.inventory-dedup.example.test", true)));
    }

    @Test
    void burpConsolidationCanDistinguishLongOriginsThatShareASuffix() {
        String endpoint = "https://example.test/items";
        String suffix = ".long-shared-environment.example.test";
        String stock = NativeCorsObservationPublisher.nativeTitle(corsObservation("http://stock" + suffix, true));
        String other = NativeCorsObservationPublisher.nativeTitle(corsObservation("http://other" + suffix, true));

        assertNotEquals(stock, other);
        assertFalse(HeaderPassiveScanner.sameIssueInstance(stock, endpoint, other, endpoint));
    }

    @Test
    void nativeCorsPublicationCanRetryAfterAnIssueFactoryFailure() {
        String endpoint = "https://retry-cors.example.test/account";
        HeaderFinding observation = corsObservation("http://stock.retry-cors.example.test", false);
        var submissions = new AtomicInteger();

        assertThrows(IllegalStateException.class, () -> NativeCorsObservationPublisher.publishOnce(
                endpoint, observation, () -> { throw new IllegalStateException("Test issue factory failure"); }));
        NativeCorsObservationPublisher.publishOnce(endpoint, observation, submissions::incrementAndGet);
        NativeCorsObservationPublisher.publishOnce(endpoint, observation, submissions::incrementAndGet);

        assertEquals(1, submissions.get());
    }

    private static HeaderFinding corsObservation(String origin, boolean knownSubdomain) {
        String title = knownSubdomain ? HeaderAnalysisEngine.HTTP_SAME_DOMAIN_CORS_OBSERVATION_PREFIX
                : HeaderAnalysisEngine.HTTP_CORS_OBSERVATION_PREFIX;
        return new HeaderFinding(title + origin, "Access-Control-Allow-Origin", origin, "", "",
                Severity.MEDIUM, Confidence.FIRM, HeaderFinding.Category.SECURITY_MISCONFIGURED);
    }
}
