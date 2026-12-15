package com.b3xal.headeranalyzer.scanner;

import com.b3xal.headeranalyzer.analyzer.SerializedCookieAnalyzer;
import com.b3xal.headeranalyzer.model.HeaderFinding;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Shared deduplication for native Burp issues emitted by the passive scan check and by the
 * source-aware HTTP listener. The latter is required for request/auth analysis because only it
 * knows whether Proxy, Repeater, Scanner, etc. is enabled in Cookies & Auth settings. */
public final class NativeIssueDeduplicator {
    private NativeIssueDeduplicator() {}
    private static final Set<String> REPORTED = ConcurrentHashMap.newKeySet();

    // Serialized cookie titles encode the format and the cookie name. Use the full title
    // so both HTTP directions share an identity and distinct long names cannot collide.
    static String issueKey(HeaderFinding finding) {
        return SerializedCookieAnalyzer.isSerializedCookieFinding(finding)
                ? finding.issueName : IssueFormatting.nativeTitle(finding);
    }

    public static boolean first(String host, String issueName) {
        return REPORTED.add(key(host, issueName));
    }

    static void release(String host, String issueName) {
        REPORTED.remove(key(host, issueName));
    }

    private static String key(String host, String issueName) {
        return (host == null ? "" : host) + "::" + issueName;
    }
}
