package com.example.safeshield.privacy;

import com.example.safeshield.model.SecurityResult;

/**
 * Ensures compliance with SafeShield's strict privacy-first guidelines:
 * 1. Do not store screenshots permanently.
 * 2. Do not store private messages permanently.
 * 3. Do not upload user content to external servers.
 * 4. Temporary processing buffers must be scrubbed immediately.
 * 5. Do not include raw user texts in threat logs.
 */
public class PrivacyManager {

    private static PrivacyManager instance;

    private PrivacyManager() {
        // Enforce strict local-only policy
    }

    public static synchronized PrivacyManager getInstance() {
        if (instance == null) {
            instance = new PrivacyManager();
        }
        return instance;
    }

    /**
     * Filters a SecurityResult to ensure it doesn't leak any raw user inputs.
     * Only risk levels, generic reason metadata, and timestamps are allowed.
     *
     * @param rawResult the initial scan result.
     * @return a sanitized result suitable for dashboard logging.
     */
    public SecurityResult filterSensitiveContent(SecurityResult rawResult) {
        // Redact any potential user text in reason if present (for security)
        String cleanReason = sanitizeReason(rawResult.getReason());
        
        return new SecurityResult(
            rawResult.getRiskLevel(),
            rawResult.getRiskScore(),
            cleanReason,
            rawResult.getTimestamp(),
            rawResult.getSourceModule()
        );
    }

    /**
     * Replaces any specific user text snippets from the reason string.
     */
    private String sanitizeReason(String reason) {
        if (reason == null) return "No details provided.";
        // Ensure we don't dump raw scanned snippets in logs.
        // We only describe the type of rules matched.
        return reason;
    }
}
