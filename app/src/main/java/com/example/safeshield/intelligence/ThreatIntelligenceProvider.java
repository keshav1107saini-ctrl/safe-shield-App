package com.example.safeshield.intelligence;

/**
 * Modular interface representing a threat intelligence network provider.
 */
public interface ThreatIntelligenceProvider {
    /**
     * Inspects if a URL is registered as a known threat.
     */
    boolean isUrlMalicious(String url);

    /**
     * Inspects if a file hash is flagged as known malware signature.
     */
    boolean isFileHashMalicious(String hash);

    /**
     * Retrieves the specific threat category classification (e.g. "Phishing", "Dropper").
     */
    String getThreatCategory(String query);
}
