package com.b3xal.headeranalyzer.ui;

import com.b3xal.headeranalyzer.model.UrlAnalysisResult;

import java.util.Map;
import java.util.Set;

final class VerificationRows {
    private VerificationRows() {}

    /** Detaches only request rows whose verification view changed, retaining their evidence for projection. */
    static boolean detach(Map<String, UrlAnalysisResult> affected, Set<String> changed,
                          Set<UrlAnalysisResult> observations) {
        boolean removed = false;
        if (changed.size() <= affected.size()) {
            for (String key : changed) {
                UrlAnalysisResult result = affected.remove(key);
                if (result != null) {
                    observations.add(result);
                    removed = true;
                }
            }
        } else {
            var entries = affected.entrySet().iterator();
            while (entries.hasNext()) {
                var entry = entries.next();
                if (changed.contains(entry.getKey())) {
                    observations.add(entry.getValue());
                    entries.remove();
                    removed = true;
                }
            }
        }
        return removed;
    }

    static String key(UrlAnalysisResult result) {
        return result.host + "|" + result.rowKey();
    }
}
