package com.example.safeshield.detector;

import com.example.safeshield.model.SecurityResult;

/**
 * Interface representing a modular threat scanner component.
 */
public interface ThreatDetector {
    /**
     * Gets the unique name of this scanner module.
     *
     * @return the name of the detector module.
     */
    String getName();

    /**
     * Analyzes given text/content and returns a SecurityResult.
     *
     * @param content the raw data to scan.
     * @return the outcome of the security analysis.
     */
    SecurityResult analyze(String content);
}
