package com.example.safeshield.utils;

/**
 * Validates the custom safety threshold values.
 */
public class ThresholdValidator {
    public static final int DEFAULT_THRESHOLD = 45;

    /**
     * Validates that the threshold resides within [0, 100].
     * If invalid, falls back safely to DEFAULT_THRESHOLD.
     */
    public static int validate(int threshold) {
        if (threshold < 0 || threshold > 100) {
            return DEFAULT_THRESHOLD;
        }
        return threshold;
    }
}
